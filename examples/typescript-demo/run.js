import fs from "node:fs";
import sec from "sec-node";

const password = process.env.SEC_PASSWORD;
if (!password) throw new Error("Set SEC_PASSWORD before running the example");

sec.init({
  username: process.env.SEC_USERNAME || "root",
  password,
  artifacts: {
    calculator: new URL("./dist/secure/calculator.sec.bin", import.meta.url),
  },
  trustedPublicKeyPem: fs.readFileSync(
    new URL("../../keys/sec-public.pem", import.meta.url),
    "utf8",
  ),
});

const calculator = sec.import("calculator");
console.log("calculate(12, 3) =", await calculator.calculate(12, 3));
