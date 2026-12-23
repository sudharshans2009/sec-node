import {
  add as addValues,
  divide as divideValues,
  multiply as multiplyValues,
  subtract as subtractValues,
} from "./calculator-utils.js";

export function add(left, right) {
  return addValues(left, right);
}

export function subtract(left, right) {
  return subtractValues(left, right);
}

export function multiply(left, right) {
  return multiplyValues(left, right);
}

export function divide(left, right) {
  return divideValues(left, right);
}

export default { add, subtract, multiply, divide };
