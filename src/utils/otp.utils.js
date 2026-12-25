/**
 * @file otp.utils.js
 * @description Utilities for generating, hashing, and verifying OTPs.
 * OTPs are NEVER stored in plain text — only their bcrypt hash is persisted.
 */

const crypto = require("crypto");
const bcrypt = require("bcryptjs");

const OTP_LENGTH = 6;
const OTP_EXPIRY_MINUTES = 10;
const MAX_OTP_ATTEMPTS = 5;
const OTP_RESEND_LIMIT = 3;        // Max resends per window
const OTP_RESEND_WINDOW_HOURS = 1; // Window duration

/**
 * Generate a cryptographically random 6-digit OTP string.
 * Uses crypto.randomInt to avoid modulo bias.
 * @returns {string} 6-digit OTP (zero-padded)
 */
const generateOTP = () => {
  const otp = crypto.randomInt(0, 1000000);
  return String(otp).padStart(OTP_LENGTH, "0");
};

/**
 * Hash an OTP with bcrypt (cost=10).
 * @param {string} otp
 * @returns {Promise<string>} bcrypt hash
 */
const hashOTP = async (otp) => {
  return bcrypt.hash(otp, 10);
};

/**
 * Verify a plain-text OTP against its stored bcrypt hash.
 * @param {string} otp        - Plain OTP submitted by user
 * @param {string} hashedOTP  - Stored bcrypt hash
 * @returns {Promise<boolean>}
 */
const verifyOTP = async (otp, hashedOTP) => {
  return bcrypt.compare(otp, hashedOTP);
};

/**
 * Returns the Date when a freshly-generated OTP should expire.
 * @returns {Date}
 */
const getOTPExpiry = () => {
  return new Date(Date.now() + OTP_EXPIRY_MINUTES * 60 * 1000);
};

module.exports = {
  generateOTP,
  hashOTP,
  verifyOTP,
  getOTPExpiry,
  OTP_EXPIRY_MINUTES,
  MAX_OTP_ATTEMPTS,
  OTP_RESEND_LIMIT,
  OTP_RESEND_WINDOW_HOURS,
};
