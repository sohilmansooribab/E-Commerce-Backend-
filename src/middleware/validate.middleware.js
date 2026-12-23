/**
 * @file validate.middleware.js
 * @description Zod schema validation middleware factory.
 * Usage: validate(schema) — validates req.body against the Zod schema.
 * On failure, cleans up any uploaded file and throws ApiError 400 with field-level details.
 */

const { ZodError } = require("zod");
const ApiError = require("../utils/ApiError");
const upload = require("./upload.middleware");

const validate = (schema) => (req, res, next) => {
  try {
    // `parse` returns the validated (and potentially transformed) data
    req.body = schema.parse(req.body ?? {});
    next();
  } catch (err) {
    if (req.file?.path) {
      upload.removeProfileFileSync(req.file.path);
      req.file = undefined;
    }

    if (err instanceof ZodError) {
      const errors = err.errors.map((e) => ({
        field: e.path.join("."),
        message: e.message,
      }));
      throw new ApiError(400, "Validation failed", errors);
    }
    next(err);
  }
};

module.exports = validate;
