/**
 * @file ApiResponse.js
 * @description Uniform success response wrapper.
 * Every controller should send responses through this class so the
 * client always receives a consistent envelope.
 */

class ApiResponse {
  /**
   * @param {number} statusCode - HTTP status code (2xx)
   * @param {string} message    - Human-readable success message
   * @param {*}      data       - Payload to return to the client
   */
  constructor(statusCode, message, data = null) {
    this.statusCode = statusCode;
    this.success = statusCode >= 200 && statusCode < 300;
    this.message = message;
    this.data = data;
  }
}

module.exports = ApiResponse;
