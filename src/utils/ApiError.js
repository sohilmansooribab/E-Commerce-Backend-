/**
 * @file ApiError.js
 * @description Custom error class that carries an HTTP status code.
 * Thrown anywhere in the application; caught by the global error handler.
 */

class ApiError extends Error {
  /**
   * @param {number} statusCode - HTTP status code (e.g. 400, 401, 404)
   * @param {string} message    - Human-readable error message
   * @param {Array}  errors     - Optional array of field-level errors (from Zod)
   */
  constructor(statusCode, message, errors = []) {
    super(message);
    this.statusCode = statusCode;
    this.errors = errors;
    this.isOperational = true; // Distinguishes thrown vs programmatic errors
    Error.captureStackTrace(this, this.constructor);
  }
}

module.exports = ApiError;
