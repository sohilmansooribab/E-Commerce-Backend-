/**
 * @file sanitize.middleware.js
 * @description Recursively strips MongoDB operator keys (`$...`), dot-notation keys (`a.b`),
 * and prototype-pollution keys from req.body, req.query, and req.params.
 * Preserves all legitimate primitive values (emails, passwords with `$`, etc.).
 */

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const isPlainObjectOrNullProto = (val) => {
  if (typeof val !== "object" || val === null) return false;
  if (Array.isArray(val) || Buffer.isBuffer(val) || val instanceof Date || val instanceof RegExp) {
    return false;
  }
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
};

const sanitizeInPlace = (value) => {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      sanitizeInPlace(value[i]);
    }
    return value;
  }

  if (!isPlainObjectOrNullProto(value)) {
    return value;
  }

  for (const key of Object.keys(value)) {
    if (key.startsWith("$") || key.includes(".") || DANGEROUS_KEYS.has(key)) {
      delete value[key];
      continue;
    }
    sanitizeInPlace(value[key]);
  }

  return value;
};

const sanitizeInputs = (req, res, next) => {
  if (req.body) sanitizeInPlace(req.body);
  if (req.query) sanitizeInPlace(req.query);
  if (req.params) sanitizeInPlace(req.params);
  next();
};

module.exports = {
  sanitizeInputs,
  sanitizeInPlace,
};
