import { toNumber } from "./calculator-values.js";

export function add(left, right) {
  return toNumber(left) + toNumber(right);
}

export function subtract(left, right) {
  return toNumber(left) - toNumber(right);
}

export function multiply(left, right) {
  return toNumber(left) * toNumber(right);
}

export function divide(left, right) {
  const divisor = toNumber(right);
  if (divisor === 0) throw new RangeError("Cannot divide by zero");
  return toNumber(left) / divisor;
}

export default { add, subtract, multiply, divide };
