/**
 * @file user.routes.js
 * @description User profile routes — all protected by JWT authenticate middleware.
 *
 *  GET   /api/users/profile         - Get authenticated user's profile
 *  PATCH /api/users/profile         - Update name, phone, profile image
 *  PATCH /api/users/change-password - Change password
 */

const express = require("express");
const router = express.Router();

const {
  getProfile,
  updateProfile,
  changePassword,
} = require("../controllers/user.controller");

const authenticate = require("../middleware/authenticate.middleware");
const validate = require("../middleware/validate.middleware");
const upload = require("../middleware/upload.middleware");
const { sanitizeInputs } = require("../middleware/sanitize.middleware");

const {
  updateProfileSchema,
  changePasswordSchema,
} = require("../validators/auth.validators");

// All user routes require authentication
router.use(authenticate);

router.get("/profile", getProfile);

router.patch(
  "/profile",
  upload.single("profileImage"),
  sanitizeInputs,
  validate(updateProfileSchema),
  updateProfile
);

router.patch("/change-password", validate(changePasswordSchema), changePassword);

module.exports = router;
