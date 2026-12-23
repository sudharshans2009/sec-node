function numbers(firstValue, secondValue) {
  const first = Number(firstValue);
  const second = Number(secondValue);
  if (!Number.isFinite(first) || !Number.isFinite(second)) {
    throw new TypeError("Enter valid numbers");
  }
  return [first, second];
}

export async function add(first, second) {
  const [left, right] = numbers(first, second);
  return left + right;
}

export async function subtract(first, second) {
  const [left, right] = numbers(first, second);
  return left - right;
}

export async function multiply(first, second) {
  const [left, right] = numbers(first, second);
  return left * right;
}

export async function divide(first, second) {
  const [left, right] = numbers(first, second);
  if (right === 0) throw new RangeError("Cannot divide by zero");
  return left / right;
}

export default { add, subtract, multiply, divide };
