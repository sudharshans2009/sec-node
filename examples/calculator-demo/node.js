import fs from "node:fs";
import sec from "../../packages/sec-management/index.js";

const username = process.env.SEC_USERNAME || "root";
const password = process.env.SEC_PASSWORD;
if (!password) throw new Error("Set SEC_PASSWORD before running the calculator demo");

sec.init({
  username,
  password,
  artifacts: {
    calculator: new URL("./src/calculator.sec.bin", import.meta.url),
  },
  trustedPublicKeyPem: fs.readFileSync(
    new URL("../../keys/sec-public.pem", import.meta.url),
    "utf8",
  ),
});

const calculator = sec.import("calculator");

for (const [operation, first, second] of [
  ["add", 12, 3],
  ["subtract", 12, 3],
  ["multiply", 12, 3],
  ["divide", 12, 3],
]) {
  console.log(`${operation}(${first}, ${second}) =`, await calculator[operation](first, second));
}
