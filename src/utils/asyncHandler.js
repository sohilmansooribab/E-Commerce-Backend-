/**
 * @file asyncHandler.js
 * @description Wraps async route handlers to forward thrown errors to
 * Express's global error handler, eliminating try/catch boilerplate.
 */

const asyncHandler = (fn) => (req, res, next) => {
  Promise.resolve(fn(req, res, next)).catch(next);
};

module.exports = asyncHandler;
