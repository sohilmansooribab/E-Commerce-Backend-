/**
 * @file token.utils.js
 * @description Utilities for generating, signing, and hashing JWT tokens
 * and opaque refresh tokens.
 */

const jwt = require("jsonwebtoken");
const crypto = require("crypto");

/**
 * Sign a short-lived JWT access token.
 * @param {Object} payload - { userId, role }
 * @returns {string} Signed JWT
 */
const generateAccessToken = (payload) => {
  return jwt.sign(payload, process.env.JWT_ACCESS_SECRET, {
    expiresIn: process.env.JWT_ACCESS_EXPIRES_IN || "15m",
    issuer: "ecommerce-api",
    audience: "ecommerce-client",
  });
};

/**
 * Sign a long-lived JWT refresh token.
 * @param {Object} payload - { userId }
 * @returns {string} Signed JWT
 */
const generateRefreshToken = (payload) => {
  return jwt.sign(payload, process.env.JWT_REFRESH_SECRET, {
    expiresIn: process.env.JWT_REFRESH_EXPIRES_IN || "7d",
    issuer: "ecommerce-api",
    audience: "ecommerce-client",
  });
};

/**
 * Verify an access token.
 * @param {string} token
 * @returns {Object} Decoded payload
 * @throws {JsonWebTokenError | TokenExpiredError}
 */
const verifyAccessToken = (token) => {
  return jwt.verify(token, process.env.JWT_ACCESS_SECRET, {
    issuer: "ecommerce-api",
    audience: "ecommerce-client",
  });
};

/**
 * Verify a refresh token.
 * @param {string} token
 * @returns {Object} Decoded payload
 */
const verifyRefreshToken = (token) => {
  return jwt.verify(token, process.env.JWT_REFRESH_SECRET, {
    issuer: "ecommerce-api",
    audience: "ecommerce-client",
  });
};

/**
 * Generate a cryptographically secure random opaque token (e.g. for
 * password-reset links). Returns both the raw token (sent to user) and
 * its SHA-256 hash (stored in DB).
 * @returns {{ rawToken: string, hashedToken: string }}
 */
const generateSecureToken = () => {
  const rawToken = crypto.randomBytes(32).toString("hex");
  const hashedToken = crypto
    .createHash("sha256")
    .update(rawToken)
    .digest("hex");
  return { rawToken, hashedToken };
};

/**
 * Hash an arbitrary string with SHA-256.
 * Used to hash refresh tokens before DB storage.
 * @param {string} value
 * @returns {string}
 */
const hashToken = (value) => {
  return crypto.createHash("sha256").update(value).digest("hex");
};

/**
 * Shared cookie options for auth cookies.
 * @param {number} maxAgeMs - Cookie TTL in milliseconds
 * @returns {Object} Express cookie options
 */
const cookieOptions = (maxAgeMs) => ({
  httpOnly: true,                                       // JS cannot access
  secure: process.env.NODE_ENV === "production",        // HTTPS only in prod
  sameSite: process.env.NODE_ENV === "production" ? "strict" : "lax",
  maxAge: maxAgeMs,
});

const ACCESS_TOKEN_MAX_AGE = 15 * 60 * 1000;          // 15 minutes
const REFRESH_TOKEN_MAX_AGE = 7 * 24 * 60 * 60 * 1000; // 7 days

module.exports = {
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
  generateSecureToken,
  hashToken,
  cookieOptions,
  ACCESS_TOKEN_MAX_AGE,
  REFRESH_TOKEN_MAX_AGE,
};
