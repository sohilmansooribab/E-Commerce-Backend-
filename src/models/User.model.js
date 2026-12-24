/**
 * @file User.model.js
 * @description Mongoose schema and model for the User entity.
 * 
 * Fields:
 *  - fullName      : User's display name
 *  - email         : Unique, lowercase, indexed
 *  - phone         : Unique phone number
 *  - password      : Bcrypt hash — NEVER plain-text
 *  - role          : CUSTOMER | ADMIN  (default CUSTOMER)
 *  - isEmailVerified: Boolean flag set to true after OTP confirmation
 *  - isActive      : Soft-disable an account without deletion
 *  - emailVerificationOTPHash : Hashed OTP stored securely
 *  - emailVerificationOTPExpiry : OTP TTL
 *  - otpResendCount  : Rate-limits resend requests within a window
 *  - otpResendWindow : Start timestamp of the current resend window
 *  - passwordResetTokenHash : Hashed reset token
 *  - passwordResetExpiry    : Reset token TTL
 *  - refreshTokenHash       : Hashed refresh token (1 session at a time)
 *  - passwordChangedAt      : Used to invalidate old access tokens
 *  - timestamps     : createdAt / updatedAt auto-managed by Mongoose
 */

const mongoose = require("mongoose");

const ROLES = {
  CUSTOMER: "CUSTOMER",
  ADMIN: "ADMIN",
};

const userSchema = new mongoose.Schema(
  {
    fullName: {
      type: String,
      required: [true, "Full name is required"],
      trim: true,
      minlength: [2, "Full name must be at least 2 characters"],
      maxlength: [100, "Full name cannot exceed 100 characters"],
    },
    email: {
      type: String,
      required: [true, "Email is required"],
      unique: true,
      lowercase: true,
      trim: true,
      match: [/^\S+@\S+\.\S+$/, "Please provide a valid email"],
    },
    phone: {
      type: String,
      required: [true, "Phone number is required"],
      unique: true,
      trim: true,
      match: [/^\+?[1-9]\d{6,14}$/, "Please provide a valid phone number"],
    },
    password: {
      type: String,
      required: [true, "Password is required"],
      minlength: [8, "Password must be at least 8 characters"],
      select: false, // Never returned by default queries
    },
    role: {
      type: String,
      enum: Object.values(ROLES),
      default: ROLES.CUSTOMER,
    },
    isEmailVerified: {
      type: Boolean,
      default: false,
    },
    isActive: {
      type: Boolean,
      default: true,
    },

    // ── OTP fields ───────────────────────────────────────────────────────────
    emailVerificationOTPHash: {
      type: String,
      select: false,
    },
    emailVerificationOTPExpiry: {
      type: Date,
      select: false,
    },
    emailVerificationOTPAttempts: {
      type: Number,
      default: 0,
      select: false,
    },
    otpResendCount: {
      type: Number,
      default: 0,
      select: false,
    },
    otpResendWindowStart: {
      type: Date,
      select: false,
    },

    // ── Password-reset fields ─────────────────────────────────────────────────
    passwordResetTokenHash: {
      type: String,
      select: false,
    },
    passwordResetExpiry: {
      type: Date,
      select: false,
    },

    // ── Session / token fields ────────────────────────────────────────────────
    refreshTokenHash: {
      type: String,
      select: false,
    },
    passwordChangedAt: {
      type: Date,
      select: false,
    },

    // ── Profile image ─────────────────────────────────────────────────────────
    profileImage: {
      type: String,
      default: null,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform(doc, ret) {
        // Strip sensitive fields from JSON output
        delete ret.password;
        delete ret.refreshTokenHash;
        delete ret.emailVerificationOTPHash;
        delete ret.emailVerificationOTPExpiry;
        delete ret.emailVerificationOTPAttempts;
        delete ret.passwordResetTokenHash;
        delete ret.passwordResetExpiry;
        delete ret.otpResendCount;
        delete ret.otpResendWindowStart;
        delete ret.passwordChangedAt;
        delete ret.__v;
        return ret;
      },
    },
  }
);

// ── Indexes ──────────────────────────────────────────────────────────────────
userSchema.index({ email: 1 });
userSchema.index({ phone: 1 });
userSchema.index({ passwordResetTokenHash: 1 });

// ── Helper: did password change after a JWT was issued? ────────────────────
userSchema.methods.passwordChangedAfter = function (jwtIssuedAt) {
  if (this.passwordChangedAt) {
    const changedAt = parseInt(this.passwordChangedAt.getTime() / 1000, 10);
    return jwtIssuedAt < changedAt;
  }
  return false;
};

const User = mongoose.model("User", userSchema);
module.exports = { User, ROLES };
