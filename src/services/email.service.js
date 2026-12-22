/**
 * @file email.service.js
 * @description Nodemailer-based email service.
 * Wraps transporter creation and provides typed send helpers.
 * Configure SMTP credentials in .env.
 */

const nodemailer = require("nodemailer");
const verificationEmailTemplate = require("../templates/verificationEmail.template");
const passwordResetEmailTemplate = require("../templates/passwordResetEmail.template");

// ── Transporter (created lazily on first use) ─────────────────────────────────
let _transporter = null;

const getTransporter = () => {
  if (_transporter) return _transporter;

  _transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT) || 587,
    secure: process.env.SMTP_SECURE === "true", // true for port 465
    auth: {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASS,
    },
  });

  return _transporter;
};

/**
 * Base send helper.
 * @param {Object} options - nodemailer mail options (to, subject, html)
 */
const sendEmail = async ({ to, subject, html }) => {
  const transporter = getTransporter();
  await transporter.sendMail({
    from: `"${process.env.EMAIL_FROM_NAME || "E-Commerce Store"}" <${process.env.SMTP_USER}>`,
    to,
    subject,
    html,
  });
};

/**
 * Send email verification OTP to a newly registered (or re-requested) user.
 * @param {string} email
 * @param {string} fullName
 * @param {string} otp
 */
const sendVerificationEmail = async (email, fullName, otp) => {
  await sendEmail({
    to: email,
    subject: "Verify Your Email — E-Commerce Store",
    html: verificationEmailTemplate(fullName, otp),
  });
};

/**
 * Send password-reset link.
 * @param {string} email
 * @param {string} fullName
 * @param {string} resetLink  - Full URL with raw token as query param
 */
const sendPasswordResetEmail = async (email, fullName, resetLink) => {
  await sendEmail({
    to: email,
    subject: "Password Reset Request — E-Commerce Store",
    html: passwordResetEmailTemplate(fullName, resetLink),
  });
};

module.exports = {
  sendVerificationEmail,
  sendPasswordResetEmail,
};
