/**
 * @file auth.controller.js
 * @description All authentication logic: register, login, email verification,
 * forgot/reset password, logout, and token refresh.
 *
 * Every handler uses asyncHandler so errors bubble to the global handler.
 */

const bcrypt = require("bcryptjs");
const { User } = require("../models/User.model");
const ApiError = require("../utils/ApiError");
const ApiResponse = require("../utils/ApiResponse");
const asyncHandler = require("../utils/asyncHandler");
const {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
  generateSecureToken,
  hashToken,
  cookieOptions,
  ACCESS_TOKEN_MAX_AGE,
  REFRESH_TOKEN_MAX_AGE,
} = require("../utils/token.utils");
const {
  generateOTP,
  hashOTP,
  verifyOTP,
  getOTPExpiry,
  OTP_RESEND_LIMIT,
  OTP_RESEND_WINDOW_HOURS,
} = require("../utils/otp.utils");
const {
  sendVerificationEmail,
  sendPasswordResetEmail,
} = require("../services/email.service");

// ── Helpers ───────────────────────────────────────────────────────────────────

/**
 * Set both auth cookies on the response.
 */
const attachAuthCookies = (res, accessToken, refreshToken) => {
  res.cookie("accessToken", accessToken, cookieOptions(ACCESS_TOKEN_MAX_AGE));
  res.cookie("refreshToken", refreshToken, cookieOptions(REFRESH_TOKEN_MAX_AGE));
};

/**
 * Clear both auth cookies.
 */
const clearAuthCookies = (res) => {
  res.clearCookie("accessToken");
  res.clearCookie("refreshToken");
};

// ── 1. Register ───────────────────────────────────────────────────────────────
const register = asyncHandler(async (req, res) => {
  const { fullName, email, phone, password } = req.body;

  // Check for duplicates (atomic, indexed queries)
  const existingEmail = await User.findOne({ email });
  if (existingEmail) {
    throw new ApiError(409, "An account with this email already exists");
  }

  const existingPhone = await User.findOne({ phone });
  if (existingPhone) {
    throw new ApiError(409, "An account with this phone number already exists");
  }

  // Hash password
  const saltRounds = Number(process.env.BCRYPT_SALT_ROUNDS) || 12;
  const passwordHash = await bcrypt.hash(password, saltRounds);

  // Generate OTP
  const otp = generateOTP();
  const otpHash = await hashOTP(otp);
  const otpExpiry = getOTPExpiry();

  // Create user
  const user = await User.create({
    fullName,
    email,
    phone,
    password: passwordHash,
    emailVerificationOTPHash: otpHash,
    emailVerificationOTPExpiry: otpExpiry,
    otpResendCount: 1,
    otpResendWindowStart: new Date(),
  });

  // Send OTP email (non-blocking — failure should not roll back registration)
  try {
    await sendVerificationEmail(email, fullName, otp);
  } catch (emailErr) {
    console.error("⚠️  Failed to send verification email:", emailErr.message);
    // User is created; they can resend OTP later
  }

  return res
    .status(201)
    .json(
      new ApiResponse(
        201,
        "Registration successful. Please check your email for the verification OTP.",
        { email: user.email }
      )
    );
});

// ── 2. Login ──────────────────────────────────────────────────────────────────
const login = asyncHandler(async (req, res) => {
  const { email, password } = req.body;

  // Fetch user WITH password and refreshTokenHash fields (normally excluded)
  const user = await User.findOne({ email }).select(
    "+password +refreshTokenHash +passwordChangedAt"
  );

  if (!user) {
    throw new ApiError(401, "Invalid email or password");
  }

  // Verify password
  const isPasswordValid = await bcrypt.compare(password, user.password);
  if (!isPasswordValid) {
    throw new ApiError(401, "Invalid email or password");
  }

  // Guard: account must be active
  if (!user.isActive) {
    throw new ApiError(
      403,
      "Your account has been deactivated. Please contact support."
    );
  }

  // Guard: email must be verified
  if (!user.isEmailVerified) {
    throw new ApiError(
      403,
      "Please verify your email address before logging in. Check your inbox for the OTP."
    );
  }

  // Generate tokens
  const accessToken = generateAccessToken({ userId: user._id, role: user.role });
  const refreshToken = generateRefreshToken({ userId: user._id });

  // Store hashed refresh token
  user.refreshTokenHash = hashToken(refreshToken);
  await user.save({ validateBeforeSave: false });

  // Set cookies
  attachAuthCookies(res, accessToken, refreshToken);

  // Build safe user payload (no sensitive data)
  const safeUser = {
    _id: user._id,
    fullName: user.fullName,
    email: user.email,
    phone: user.phone,
    role: user.role,
    profileImage: user.profileImage,
    isEmailVerified: user.isEmailVerified,
  };

  return res
    .status(200)
    .json(new ApiResponse(200, "Login successful", { user: safeUser, accessToken }));
});

// ── 3a. Verify Email ──────────────────────────────────────────────────────────
const verifyEmail = asyncHandler(async (req, res) => {
  const { email, otp } = req.body;

  const user = await User.findOne({ email }).select(
    "+emailVerificationOTPHash +emailVerificationOTPExpiry"
  );

  if (!user) {
    throw new ApiError(404, "No account found with this email address");
  }

  if (user.isEmailVerified) {
    throw new ApiError(400, "Email is already verified");
  }

  if (!user.emailVerificationOTPHash || !user.emailVerificationOTPExpiry) {
    throw new ApiError(400, "No OTP found. Please request a new one.");
  }

  // Check expiry
  if (user.emailVerificationOTPExpiry < new Date()) {
    throw new ApiError(400, "OTP has expired. Please request a new one.");
  }

  // Verify OTP
  const isOTPValid = await verifyOTP(otp, user.emailVerificationOTPHash);
  if (!isOTPValid) {
    throw new ApiError(400, "Invalid OTP. Please try again.");
  }

  // Mark as verified and clear OTP fields
  user.isEmailVerified = true;
  user.emailVerificationOTPHash = undefined;
  user.emailVerificationOTPExpiry = undefined;
  user.otpResendCount = 0;
  user.otpResendWindowStart = undefined;
  await user.save({ validateBeforeSave: false });

  return res
    .status(200)
    .json(new ApiResponse(200, "Email verified successfully. You can now log in."));
});

// ── 3b. Resend Verification OTP ───────────────────────────────────────────────
const resendVerification = asyncHandler(async (req, res) => {
  const { email } = req.body;

  const user = await User.findOne({ email }).select(
    "+emailVerificationOTPHash +emailVerificationOTPExpiry +otpResendCount +otpResendWindowStart"
  );

  if (!user) {
    // Generic message to prevent email enumeration
    return res
      .status(200)
      .json(
        new ApiResponse(
          200,
          "If this email is registered and unverified, a new OTP has been sent."
        )
      );
  }

  if (user.isEmailVerified) {
    throw new ApiError(400, "This email is already verified.");
  }

  // ── Rate limiting: max OTP_RESEND_LIMIT resends per OTP_RESEND_WINDOW_HOURS ─
  const windowStart = user.otpResendWindowStart || new Date(0);
  const windowExpiry = new Date(
    windowStart.getTime() + OTP_RESEND_WINDOW_HOURS * 60 * 60 * 1000
  );
  const now = new Date();

  if (now < windowExpiry && user.otpResendCount >= OTP_RESEND_LIMIT) {
    const minutesLeft = Math.ceil((windowExpiry - now) / 60000);
    throw new ApiError(
      429,
      `Too many OTP requests. Please wait ${minutesLeft} minute(s) before requesting again.`
    );
  }

  // Reset window if expired
  if (now >= windowExpiry) {
    user.otpResendCount = 0;
    user.otpResendWindowStart = now;
  }

  // Generate new OTP
  const otp = generateOTP();
  const otpHash = await hashOTP(otp);

  user.emailVerificationOTPHash = otpHash;
  user.emailVerificationOTPExpiry = getOTPExpiry();
  user.otpResendCount = (user.otpResendCount || 0) + 1;
  if (!user.otpResendWindowStart || now >= windowExpiry) {
    user.otpResendWindowStart = now;
  }

  await user.save({ validateBeforeSave: false });

  try {
    await sendVerificationEmail(email, user.fullName, otp);
  } catch (err) {
    console.error("⚠️  Failed to resend OTP:", err.message);
  }

  return res
    .status(200)
    .json(
      new ApiResponse(
        200,
        "If this email is registered and unverified, a new OTP has been sent."
      )
    );
});

// ── 4a. Forgot Password ───────────────────────────────────────────────────────
const forgotPassword = asyncHandler(async (req, res) => {
  const { email } = req.body;

  const user = await User.findOne({ email });

  // Always return success to prevent email enumeration
  const genericResponse = new ApiResponse(
    200,
    "If an account with this email exists, you will receive a password reset link."
  );

  if (!user || !user.isActive) {
    return res.status(200).json(genericResponse);
  }

  // Generate secure reset token
  const { rawToken, hashedToken } = generateSecureToken();
  const expiry = new Date(Date.now() + 15 * 60 * 1000); // 15 minutes

  user.passwordResetTokenHash = hashedToken;
  user.passwordResetExpiry = expiry;
  await user.save({ validateBeforeSave: false });

  const resetLink = `${process.env.FRONTEND_URL}/reset-password?token=${rawToken}`;

  try {
    await sendPasswordResetEmail(email, user.fullName, resetLink);
  } catch (err) {
    // Roll back token if email fails
    user.passwordResetTokenHash = undefined;
    user.passwordResetExpiry = undefined;
    await user.save({ validateBeforeSave: false });
    throw new ApiError(500, "Failed to send password reset email. Please try again.");
  }

  return res.status(200).json(genericResponse);
});

// ── 4b. Reset Password ────────────────────────────────────────────────────────
const resetPassword = asyncHandler(async (req, res) => {
  const { token, password } = req.body;

  // Hash incoming token for comparison
  const hashedToken = hashToken(token);

  const user = await User.findOne({
    passwordResetTokenHash: hashedToken,
    passwordResetExpiry: { $gt: new Date() },
  }).select("+passwordResetTokenHash +passwordResetExpiry +refreshTokenHash");

  if (!user) {
    throw new ApiError(400, "Password reset token is invalid or has expired.");
  }

  // Hash new password
  const saltRounds = Number(process.env.BCRYPT_SALT_ROUNDS) || 12;
  user.password = await bcrypt.hash(password, saltRounds);
  user.passwordChangedAt = new Date();

  // Invalidate existing sessions
  user.refreshTokenHash = undefined;
  user.passwordResetTokenHash = undefined;
  user.passwordResetExpiry = undefined;

  await user.save({ validateBeforeSave: false });

  // Clear cookies in case user is logged in on same device
  clearAuthCookies(res);

  return res
    .status(200)
    .json(
      new ApiResponse(
        200,
        "Password has been reset successfully. Please log in with your new password."
      )
    );
});

// ── 5a. Logout ────────────────────────────────────────────────────────────────
const logout = asyncHandler(async (req, res) => {
  // req.user is set by the auth middleware
  await User.findByIdAndUpdate(
    req.user._id,
    { $unset: { refreshTokenHash: "" } },
    { new: true }
  );

  clearAuthCookies(res);

  return res
    .status(200)
    .json(new ApiResponse(200, "Logged out successfully."));
});

// ── 5b. Refresh Access Token ──────────────────────────────────────────────────
const refreshAccessToken = asyncHandler(async (req, res) => {
  const incomingRefreshToken =
    req.cookies?.refreshToken || req.body?.refreshToken;

  if (!incomingRefreshToken) {
    throw new ApiError(401, "Refresh token not found. Please log in again.");
  }

  // Verify JWT signature
  let decoded;
  try {
    decoded = verifyRefreshToken(incomingRefreshToken);
  } catch {
    throw new ApiError(401, "Invalid or expired refresh token. Please log in again.");
  }

  // Fetch user with stored hash
  const user = await User.findById(decoded.userId).select("+refreshTokenHash");

  if (!user) {
    throw new ApiError(401, "User not found. Please log in again.");
  }

  // Prevent refresh token reuse (rotation + DB check)
  const incomingHash = hashToken(incomingRefreshToken);
  if (!user.refreshTokenHash || user.refreshTokenHash !== incomingHash) {
    // Possible token theft — invalidate all sessions
    user.refreshTokenHash = undefined;
    await user.save({ validateBeforeSave: false });
    clearAuthCookies(res);
    throw new ApiError(
      401,
      "Refresh token is invalid or already used. Please log in again."
    );
  }

  if (!user.isActive) {
    throw new ApiError(403, "Account deactivated. Please contact support.");
  }

  // Rotate tokens
  const newAccessToken = generateAccessToken({ userId: user._id, role: user.role });
  const newRefreshToken = generateRefreshToken({ userId: user._id });

  user.refreshTokenHash = hashToken(newRefreshToken);
  await user.save({ validateBeforeSave: false });

  attachAuthCookies(res, newAccessToken, newRefreshToken);

  return res
    .status(200)
    .json(
      new ApiResponse(200, "Access token refreshed successfully.", {
        accessToken: newAccessToken,
      })
    );
});

module.exports = {
  register,
  login,
  verifyEmail,
  resendVerification,
  forgotPassword,
  resetPassword,
  logout,
  refreshAccessToken,
};
