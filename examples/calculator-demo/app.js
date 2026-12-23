import sec from "sec-node/browser";

const DEMO_PASSWORD = "demo-password";
const loginPanel = document.querySelector("#login-panel");
const calculatorPanel = document.querySelector("#calculator-panel");
const loginForm = document.querySelector("#login-form");
const calculatorForm = document.querySelector("#calculator-form");
const loginError = document.querySelector("#login-error");
const calculationError = document.querySelector("#calculation-error");
const result = document.querySelector("#result");
const historyList = document.querySelector("#history");
let signedInUser = null;
let calculator = null;

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(loginForm);
  const username = String(form.get("username") || "").trim();
  const password = String(form.get("password") || "");

  if (username !== "root" || password !== DEMO_PASSWORD) {
    loginError.textContent = "Invalid username or password.";
    return;
  }

  loginError.textContent = "";
  try {
    const trustedPublicKeyPem = await fetch("../../keys/sec-public.pem").then((response) => {
      if (!response.ok) throw new Error("Could not load the trusted SEC signing key.");
      return response.text();
    });
    calculator = sec.import("calculator", {
      username,
      password,
      trustedPublicKeyPem,
      artifacts: {
        calculator: "./src/calculator.sec.bin",
      },
    });
    await calculator.ready();
  } catch (error) {
    loginError.textContent = error.message || "Sign-in failed.";
    calculator = null;
    return;
  }

  signedInUser = username;
  document.querySelector("#signed-in-user").textContent = username;
  loginError.textContent = "";
  loginPanel.hidden = true;
  calculatorPanel.hidden = false;
  document.querySelector("#first-number").focus();
});

calculatorForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  calculationError.textContent = "";

  if (!signedInUser) {
    calculationError.textContent = "Sign in before calculating.";
    return;
  }

  const form = new FormData(calculatorForm);
  const operationName = String(form.get("operation"));
  const handler = calculator?.[operationName];
  if (!handler) {
    calculationError.textContent = "Unknown calculator operation.";
    return;
  }

  try {
    const calculation = {
      first: String(form.get("first")),
      second: String(form.get("second")),
    };
    const value = await handler(Number(calculation.first), Number(calculation.second));
    result.textContent = new Intl.NumberFormat(undefined, {
      maximumFractionDigits: 10,
    }).format(value);

    const first = Number(calculation.first);
    const second = Number(calculation.second);
    const symbols = { add: "+", subtract: "−", multiply: "×", divide: "÷" };
    addHistory(`${first} ${symbols[operationName]} ${second} = ${value}`);
  } catch (error) {
    calculationError.textContent = error.message || "Calculation failed.";
  }
});

document.querySelector("#sign-out").addEventListener("click", () => {
  signedInUser = null;
  loginForm.reset();
  document.querySelector("#username").value = "root";
  calculatorForm.reset();
  loginError.textContent = "";
  calculationError.textContent = "";
  result.textContent = "Enter two numbers to begin";
  calculatorPanel.hidden = true;
  loginPanel.hidden = false;
  calculator = null;
  document.querySelector("#password").focus();
});

document.querySelector("#clear-history").addEventListener("click", () => {
  historyList.replaceChildren();
});

function addHistory(entry) {
  const item = document.createElement("li");
  item.textContent = entry;
  historyList.prepend(item);
  while (historyList.children.length > 10) {
    historyList.lastElementChild.remove();
  }
}
