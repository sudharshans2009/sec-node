/**
 * Canonical JSON serialization helpers.
 * @module sec-common/canonical
 */

/**
 * Serializes JSON-compatible values with object keys sorted recursively.
 * @param {unknown} value Value to serialize.
 * @returns {string} Canonical JSON text.
 */
export function canonicalSecJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalSecJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalSecJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}
