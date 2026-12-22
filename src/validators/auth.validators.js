/**
 * @file auth.validators.js
 * @description Zod schemas for validating authentication request bodies.
 * Each schema is used in the corresponding route via the `validate` middleware.
 */

const { z } = require("zod");

// ── Password strength rule (reused across schemas) ───────────────────────────
const strongPassword = z
  .string()
  .min(8, "Password must be at least 8 characters")
  .regex(/[A-Z]/, "Password must contain at least one uppercase letter")
  .regex(/[a-z]/, "Password must contain at least one lowercase letter")
  .regex(/[0-9]/, "Password must contain at least one number")
  .regex(
    /[^A-Za-z0-9]/,
    "Password must contain at least one special character"
  );

// ── Registration ──────────────────────────────────────────────────────────────
const registerSchema = z
  .object({
    fullName: z
      .string({ required_error: "Full name is required" })
      .trim()
      .min(2, "Full name must be at least 2 characters")
      .max(100, "Full name cannot exceed 100 characters"),
    email: z
      .string({ required_error: "Email is required" })
      .email("Please provide a valid email address")
      .toLowerCase(),
    phone: z
      .string({ required_error: "Phone number is required" })
      .regex(
        /^\+?[1-9]\d{6,14}$/,
        "Please provide a valid phone number (e.g. +919876543210)"
      ),
    password: strongPassword,
    confirmPassword: z.string({ required_error: "Confirm password is required" }),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: "Passwords do not match",
    path: ["confirmPassword"],
  });

// ── Login ─────────────────────────────────────────────────────────────────────
const loginSchema = z.object({
  email: z
    .string({ required_error: "Email is required" })
    .email("Please provide a valid email address")
    .toLowerCase(),
  password: z.string({ required_error: "Password is required" }).min(1),
});

// ── Verify Email ──────────────────────────────────────────────────────────────
const verifyEmailSchema = z.object({
  email: z
    .string({ required_error: "Email is required" })
    .email("Please provide a valid email address")
    .toLowerCase(),
  otp: z
    .string({ required_error: "OTP is required" })
    .length(6, "OTP must be exactly 6 digits")
    .regex(/^\d{6}$/, "OTP must contain only digits"),
});

// ── Resend Verification OTP ───────────────────────────────────────────────────
const resendVerificationSchema = z.object({
  email: z
    .string({ required_error: "Email is required" })
    .email("Please provide a valid email address")
    .toLowerCase(),
});

// ── Forgot Password ───────────────────────────────────────────────────────────
const forgotPasswordSchema = z.object({
  email: z
    .string({ required_error: "Email is required" })
    .email("Please provide a valid email address")
    .toLowerCase(),
});

// ── Reset Password ────────────────────────────────────────────────────────────
const resetPasswordSchema = z
  .object({
    token: z.string({ required_error: "Reset token is required" }).min(1),
    password: strongPassword,
    confirmPassword: z.string({ required_error: "Confirm password is required" }),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: "Passwords do not match",
    path: ["confirmPassword"],
  });

// ── Change Password ───────────────────────────────────────────────────────────
const changePasswordSchema = z
  .object({
    currentPassword: z.string({ required_error: "Current password is required" }).min(1),
    newPassword: strongPassword,
    confirmNewPassword: z.string({ required_error: "Confirm new password is required" }),
  })
  .refine((data) => data.newPassword === data.confirmNewPassword, {
    message: "New passwords do not match",
    path: ["confirmNewPassword"],
  })
  .refine((data) => data.currentPassword !== data.newPassword, {
    message: "New password must be different from current password",
    path: ["newPassword"],
  });

// ── Update Profile ────────────────────────────────────────────────────────────
const updateProfileSchema = z.object({
  fullName: z
    .string()
    .trim()
    .min(2, "Full name must be at least 2 characters")
    .max(100, "Full name cannot exceed 100 characters")
    .optional(),
  phone: z
    .string()
    .regex(
      /^\+?[1-9]\d{6,14}$/,
      "Please provide a valid phone number"
    )
    .optional(),
});

module.exports = {
  registerSchema,
  loginSchema,
  verifyEmailSchema,
  resendVerificationSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
  changePasswordSchema,
  updateProfileSchema,
};
