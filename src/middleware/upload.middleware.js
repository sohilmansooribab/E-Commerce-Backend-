/**
 * @file upload.middleware.js
 * @description Multer configuration for profile image uploads.
 * Stores files locally under /uploads/profiles/.
 * Max size: 2 MB. Allowed types: JPEG, PNG, WebP.
 */

const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const ApiError = require("../utils/ApiError");

const PROFILE_UPLOAD_DIR = path.resolve(__dirname, "../../uploads/profiles");

const ensureUploadDir = () => {
  fs.mkdirSync(PROFILE_UPLOAD_DIR, { recursive: true });
};

ensureUploadDir();

const removeProfileFileSync = (filePath) => {
  if (!filePath || typeof filePath !== "string") return;
  const resolved = path.resolve(filePath);
  if (!resolved.startsWith(PROFILE_UPLOAD_DIR + path.sep)) return;
  try {
    fs.unlinkSync(resolved);
  } catch (err) {
    if (err.code !== "ENOENT") {
      console.error("⚠️  Failed to remove profile file:", err.message);
    }
  }
};

const storage = multer.diskStorage({
  destination(req, file, cb) {
    try {
      ensureUploadDir();
      cb(null, PROFILE_UPLOAD_DIR);
    } catch (err) {
      cb(err);
    }
  },
  filename(req, file, cb) {
    const uniqueSuffix = crypto.randomBytes(16).toString("hex");
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, `${req.user._id}-${uniqueSuffix}${ext}`);
  },
});

const fileFilter = (req, file, cb) => {
  const allowed = ["image/jpeg", "image/jpg", "image/png", "image/webp"];
  if (allowed.includes(file.mimetype)) {
    cb(null, true);
  } else {
    cb(new ApiError(400, "Only JPEG, PNG, and WebP images are allowed."), false);
  }
};

const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 }, // 2 MB
  fileFilter,
});

upload.PROFILE_UPLOAD_DIR = PROFILE_UPLOAD_DIR;
upload.removeProfileFileSync = removeProfileFileSync;

module.exports = upload;
