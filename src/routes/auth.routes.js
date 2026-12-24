/**
 * @file auth.routes.js
 * @description Authentication routes.
 * All POST bodies pass through the Zod `validate` middleware first,
 * then the corresponding controller handles the business logic.
 *
 * Public routes (no auth required):
 *  POST /api/auth/register
 *  POST /api/auth/login
 *  POST /api/auth/verify-email
 *  POST /api/auth/resend-verification
 *  POST /api/auth/forgot-password
 *  POST /api/auth/reset-password
 *  POST /api/auth/refresh-token
 *
 * Protected routes:
 *  POST /api/auth/logout  (requires valid access token)
 */

const express = require("express");
const rateLimit = require("express-rate-limit");
const router = express.Router();

const {
  register,
  login,
  verifyEmail,
  resendVerification,
  forgotPassword,
  resetPassword,
  logout,
  refreshAccessToken,
} = require("../controllers/auth.controller");

const validate = require("../middleware/validate.middleware");
const authenticate = require("../middleware/authenticate.middleware");

const {
  registerSchema,
  loginSchema,
  verifyEmailSchema,
  resendVerificationSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
} = require("../validators/auth.validators");

// ── Rate limiters ─────────────────────────────────────────────────────────────

/** Login: 10 attempts per 15 minutes per IP */
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: {
    success: false,
    message: "Too many login attempts. Please try again after 15 minutes.",
  },
  standardHeaders: true,
  legacyHeaders: false,
});

/** OTP / forgot-password: 5 requests per 60 minutes per IP */
const otpLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 5,
  message: {
    success: false,
    message: "Too many OTP requests. Please try again after 1 hour.",
  },
  standardHeaders: true,
  legacyHeaders: false,
});

/** Email verification: 10 attempts per 15 minutes per IP */
const verifyEmailLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: {
    success: false,
    message: "Too many email verification attempts. Please try again after 15 minutes.",
  },
  standardHeaders: true,
  legacyHeaders: false,
});

// ── Routes ────────────────────────────────────────────────────────────────────

router.post("/register", validate(registerSchema), register);
router.post("/login", loginLimiter, validate(loginSchema), login);
router.post(
  "/verify-email",
  verifyEmailLimiter,
  validate(verifyEmailSchema),
  verifyEmail
);
router.post(
  "/resend-verification",
  otpLimiter,
  validate(resendVerificationSchema),
  resendVerification
);
router.post(
  "/forgot-password",
  otpLimiter,
  validate(forgotPasswordSchema),
  forgotPassword
);
router.post("/reset-password", validate(resetPasswordSchema), resetPassword);
router.post("/refresh-token", refreshAccessToken);
router.post("/logout", authenticate, logout);

module.exports = router;
