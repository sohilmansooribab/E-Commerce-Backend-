/**
 * @file htmlEscape.js
 * @description Escapes HTML special characters before interpolating user data into email templates.
 */

const HTML_ESCAPE_MAP = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

const escapeHtml = (value = "") =>
  String(value).replace(/[&<>"']/g, (char) => HTML_ESCAPE_MAP[char]);

module.exports = escapeHtml;
