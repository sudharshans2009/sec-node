import sec from "sec-node/browser";

const button = document.querySelector("#calculate");
const passwordInput = document.querySelector("#password");
const result = document.querySelector("#result");

button.addEventListener("click", async () => {
  button.disabled = true;
  result.textContent = "Loading signed artifact...";
  try {
    const trustedPublicKeyPem = await fetch("/sec-public-key.pem").then(
      async (response) => {
        if (!response.ok)
          throw new Error(`Public key request failed: ${response.status}`);
        return response.text();
      },
    );
    const calculator = sec.import("calculator", {
      username: "root",
      password: passwordInput.value,
      trustedPublicKeyPem,
      artifacts: { calculator: "/sec/calculator.sec.bin" },
    });
    result.textContent = `12 + 3 = ${await calculator.addNumbers(12, 3)}`;
  } catch (error) {
    result.textContent = `SEC error: ${error.message}`;
  } finally {
    button.disabled = false;
  }
});
