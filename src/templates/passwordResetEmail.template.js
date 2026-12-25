/**
 * @file passwordResetEmail.template.js
 * @description HTML email template for password reset links.
 *
 * @param {string} fullName   - Recipient's display name
 * @param {string} resetLink  - Full reset URL with token
 * @returns {string} HTML string
 */

const escapeHtml = require("../utils/htmlEscape");

const passwordResetEmailTemplate = (fullName, resetLink) => `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Reset Your Password</title>
  <style>
    body { font-family: Arial, sans-serif; background: #f4f4f4; margin: 0; padding: 0; }
    .container { max-width: 600px; margin: 40px auto; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,.1); }
    .header { background: #d93025; padding: 24px; text-align: center; }
    .header h1 { color: #fff; margin: 0; font-size: 22px; }
    .body { padding: 32px; }
    .btn { display: inline-block; background: #d93025; color: #fff; text-decoration: none; padding: 14px 28px; border-radius: 6px; font-size: 16px; font-weight: bold; margin: 24px 0; }
    .footer { background: #f9f9f9; padding: 16px; text-align: center; font-size: 12px; color: #888; }
    p { color: #333; line-height: 1.6; }
    .link-box { word-break: break-all; background: #f9f9f9; padding: 12px; border-radius: 4px; font-size: 12px; color: #555; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🔒 Password Reset Request</h1>
    </div>
    <div class="body">
      <p>Hi <strong>${escapeHtml(fullName)}</strong>,</p>
      <p>We received a request to reset your password. Click the button below to set a new password:</p>
      <div style="text-align:center;">
        <a class="btn" href="${resetLink}">Reset Password</a>
      </div>
      <p>Or copy and paste this link in your browser:</p>
      <div class="link-box">${resetLink}</div>
      <p>This link is valid for <strong>15 minutes</strong>. If you did not request a password reset, please ignore this email — your account is safe.</p>
    </div>
    <div class="footer">
      <p>&copy; ${new Date().getFullYear()} E-Commerce Store. All rights reserved.</p>
    </div>
  </div>
</body>
</html>
`;

module.exports = passwordResetEmailTemplate;
