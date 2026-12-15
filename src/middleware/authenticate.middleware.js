/**
 * @file authenticate.middleware.js
 * @description JWT authentication middleware.
 * 
 * Reads the access token from:
 *  1. The `accessToken` HTTP-only cookie (preferred)
 *  2. The `Authorization: Bearer <token>` header (for API clients / Postman)
 * 
 * On success: attaches `req.user` with the full user document.
 * On failure: throws ApiError 401.
 */

const { verifyAccessToken } = require("../utils/token.utils");
const { User } = require("../models/User.model");
const ApiError = require("../utils/ApiError");
const asyncHandler = require("../utils/asyncHandler");

const authenticate = asyncHandler(async (req, res, next) => {
  let token;

  // 1. Try cookie
  if (req.cookies?.accessToken) {
    token = req.cookies.accessToken;
  }
  // 2. Try Authorization header
  else if (
    req.headers.authorization &&
    req.headers.authorization.startsWith("Bearer ")
  ) {
    token = req.headers.authorization.split(" ")[1];
  }

  if (!token) {
    throw new ApiError(401, "Access denied. Please log in.");
  }

  // Verify signature and expiry
  let decoded;
  try {
    decoded = verifyAccessToken(token);
  } catch (err) {
    if (err.name === "TokenExpiredError") {
      throw new ApiError(401, "Session expired. Please refresh your token or log in again.");
    }
    throw new ApiError(401, "Invalid token. Please log in again.");
  }

  // Fetch user (excludes password and sensitive fields by default)
  const user = await User.findById(decoded.userId).select("+passwordChangedAt");

  if (!user) {
    throw new ApiError(401, "The user belonging to this token no longer exists.");
  }

  if (!user.isActive) {
    throw new ApiError(403, "Your account has been deactivated.");
  }

  // Guard: token issued before a password change is invalid
  if (user.passwordChangedAfter(decoded.iat)) {
    throw new ApiError(
      401,
      "Password was recently changed. Please log in again."
    );
  }

  req.user = user;
  next();
});

module.exports = authenticate;
