/**
 * @file user.controller.js
 * @description User profile operations:
 *  - GET  /api/users/profile      - Fetch authenticated user's profile
 *  - PATCH /api/users/profile     - Update name, phone, profile image
 *  - PATCH /api/users/change-password - Change password (requires current password)
 */

const bcrypt = require("bcryptjs");
const path = require("path");
const { User } = require("../models/User.model");
const ApiError = require("../utils/ApiError");
const ApiResponse = require("../utils/ApiResponse");
const asyncHandler = require("../utils/asyncHandler");
const upload = require("../middleware/upload.middleware");

// ── GET /api/users/profile ────────────────────────────────────────────────────
const getProfile = asyncHandler(async (req, res) => {
  // req.user is populated by authenticate middleware (excludes sensitive fields)
  const user = await User.findById(req.user._id);

  if (!user) {
    throw new ApiError(404, "User not found.");
  }

  return res
    .status(200)
    .json(new ApiResponse(200, "Profile fetched successfully.", user));
});

// ── PATCH /api/users/profile ──────────────────────────────────────────────────
const updateProfile = asyncHandler(async (req, res) => {
  const { fullName, phone } = req.body;

  // Build update object — only allow safe fields
  const updates = {};
  if (fullName) updates.fullName = fullName;

  // Check phone uniqueness if phone is being changed
  if (phone) {
    const existingPhone = await User.findOne({
      phone,
      _id: { $ne: req.user._id },
    });
    if (existingPhone) {
      throw new ApiError(409, "This phone number is already in use.");
    }
    updates.phone = phone;
  }

  // Handle profile image upload (multer middleware adds req.file)
  const previousProfileImage = req.user.profileImage;
  if (req.file) {
    updates.profileImage = `/uploads/profiles/${req.file.filename}`;
  }

  if (Object.keys(updates).length === 0) {
    throw new ApiError(400, "No update data provided.");
  }

  const updatedUser = await User.findByIdAndUpdate(req.user._id, updates, {
    new: true,
    runValidators: true,
  });

  if (req.file && previousProfileImage) {
    const oldFilename = path.basename(previousProfileImage);
    if (oldFilename && oldFilename !== req.file.filename) {
      upload.removeProfileFileSync(
        path.join(upload.PROFILE_UPLOAD_DIR, oldFilename)
      );
    }
  }

  return res
    .status(200)
    .json(new ApiResponse(200, "Profile updated successfully.", updatedUser));
});

// ── PATCH /api/users/change-password ─────────────────────────────────────────
const changePassword = asyncHandler(async (req, res) => {
  const { currentPassword, newPassword } = req.body;

  // Fetch user WITH password
  const user = await User.findById(req.user._id).select(
    "+password +refreshTokenHash"
  );

  if (!user) {
    throw new ApiError(404, "User not found.");
  }

  // Verify current password
  const isCurrentValid = await bcrypt.compare(currentPassword, user.password);
  if (!isCurrentValid) {
    throw new ApiError(400, "Current password is incorrect.");
  }

  // Hash and save new password
  const saltRounds = Number(process.env.BCRYPT_SALT_ROUNDS) || 12;
  user.password = await bcrypt.hash(newPassword, saltRounds);
  user.passwordChangedAt = new Date();

  // Invalidate existing refresh tokens (force re-login on other devices)
  user.refreshTokenHash = undefined;

  await user.save({ validateBeforeSave: false });

  return res
    .status(200)
    .json(
      new ApiResponse(
        200,
        "Password changed successfully. You may need to log in again on other devices."
      )
    );
});

module.exports = {
  getProfile,
  updateProfile,
  changePassword,
};
