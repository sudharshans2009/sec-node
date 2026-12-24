export function toNumber(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) {
    throw new TypeError("Calculator values must be finite numbers");
  }
  return number;
}
