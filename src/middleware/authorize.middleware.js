/**
 * @file authorize.middleware.js
 * @description Role-based access control (RBAC) middleware.
 * Usage: authorize("ADMIN") or authorize("ADMIN", "CUSTOMER")
 * Must come AFTER the authenticate middleware.
 */

const ApiError = require("../utils/ApiError");

const authorize = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      throw new ApiError(
        403,
        "You do not have permission to perform this action."
      );
    }
    next();
  };
};

module.exports = authorize;
