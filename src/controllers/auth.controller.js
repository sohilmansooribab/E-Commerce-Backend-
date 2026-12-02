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

