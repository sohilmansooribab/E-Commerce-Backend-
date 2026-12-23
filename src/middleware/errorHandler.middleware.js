/**
 * @file errorHandler.middleware.js
 * @description Centralized Express error handler.
 * Catches all errors forwarded via next(err), including:
 *  - ApiError (operational errors with statusCode)
 *  - Mongoose validation / cast / duplicate-key errors
 *  - JWT errors
 *  - Unexpected runtime errors
 */

const ApiError = require("../utils/ApiError");
const upload = require("./upload.middleware");

// eslint-disable-next-line no-unused-vars
const errorHandler = (err, req, res, next) => {
  let error = err;

  if (req.file?.path) {
    upload.removeProfileFileSync(req.file.path);
  }

  // ── Convert known error types to ApiError ──────────────────────────────────

  // Mongoose: invalid ObjectId
  if (err.name === "CastError") {
    error = new ApiError(400, `Invalid ${err.path}: ${err.value}`);
  }

  // Mongoose: duplicate key (email / phone unique constraint)
  if (err.code === 11000) {
    const field = Object.keys(err.keyValue)[0];
    error = new ApiError(
      409,
      `An account with this ${field} already exists.`
    );
  }

  // Mongoose: schema validation
  if (err.name === "ValidationError") {
    const messages = Object.values(err.errors).map((e) => e.message);
    error = new ApiError(400, messages.join(". "));
  }

  // Multer file upload errors
  if (err.name === "MulterError") {
    if (err.code === "LIMIT_FILE_SIZE") {
      error = new ApiError(413, "Uploaded file is too large. Maximum size is 2 MB.");
    } else {
      error = new ApiError(400, err.message || "File upload failed.");
    }
  }

  // JWT
  if (err.name === "JsonWebTokenError") {
    error = new ApiError(401, "Invalid token. Please log in again.");
  }
  if (err.name === "TokenExpiredError") {
    error = new ApiError(401, "Token has expired. Please log in again.");
  }

  // ── If still a plain Error, treat as 500 ──────────────────────────────────
  if (!(error instanceof ApiError)) {
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const message =
      process.env.NODE_ENV === "production"
        ? "Something went wrong. Please try again later."
        : error.message || "Internal Server Error";
    error = new ApiError(statusCode, message);
  }

  // ── Log server errors ─────────────────────────────────────────────────────
  if (error.statusCode >= 500) {
    console.error("🔴 SERVER ERROR:", {
      message: err.message,
      stack: err.stack,
      path: req.path,
      method: req.method,
    });
  }

  return res.status(error.statusCode).json({
    success: false,
    statusCode: error.statusCode,
    message: error.message,
    errors: error.errors || [],
    ...(process.env.NODE_ENV !== "production" && { stack: err.stack }),
  });
};

module.exports = errorHandler;
