/**
 * @file verificationEmail.template.js
 * @description HTML email template for OTP-based email verification.
 *
 * @param {string} fullName  - Recipient's display name
 * @param {string} otp       - 6-digit OTP
 * @returns {string} HTML string
 */

const escapeHtml = require("../utils/htmlEscape");

const verificationEmailTemplate = (fullName, otp) => `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Verify Your Email</title>
  <style>
    body { font-family: Arial, sans-serif; background: #f4f4f4; margin: 0; padding: 0; }
    .container { max-width: 600px; margin: 40px auto; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,.1); }
    .header { background: #1a73e8; padding: 24px; text-align: center; }
    .header h1 { color: #fff; margin: 0; font-size: 22px; }
    .body { padding: 32px; }
    .otp-box { background: #f0f4ff; border: 2px dashed #1a73e8; border-radius: 8px; text-align: center; padding: 24px; margin: 24px 0; }
    .otp-code { font-size: 42px; font-weight: bold; letter-spacing: 10px; color: #1a73e8; }
    .footer { background: #f9f9f9; padding: 16px; text-align: center; font-size: 12px; color: #888; }
    p { color: #333; line-height: 1.6; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛒 E-Commerce Store</h1>
    </div>
    <div class="body">
      <p>Hi <strong>${escapeHtml(fullName)}</strong>,</p>
      <p>Thank you for creating an account. Please use the OTP below to verify your email address:</p>
      <div class="otp-box">
        <div class="otp-code">${otp}</div>
      </div>
      <p>This OTP is valid for <strong>10 minutes</strong>. Do not share it with anyone.</p>
      <p>If you did not create an account, please ignore this email.</p>
    </div>
    <div class="footer">
      <p>&copy; ${new Date().getFullYear()} E-Commerce Store. All rights reserved.</p>
    </div>
  </div>
</body>
</html>
`;

module.exports = verificationEmailTemplate;
