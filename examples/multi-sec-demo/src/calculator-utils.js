export function add(left, right) {
  return Number(left) + Number(right);
}

export function subtract(left, right) {
  return Number(left) - Number(right);
}

export function multiply(left, right) {
  return Number(left) * Number(right);
}

export function divide(left, right) {
  const divisor = Number(right);
  if (divisor === 0) throw new RangeError("Cannot divide by zero");
  return Number(left) / divisor;
}

export default { add, subtract, multiply, divide };
