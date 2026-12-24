import fs from "node:fs";
import { createSecRuntime } from "../../packages/sec-management/index.js";

const password = process.env.SEC_PASSWORD;
if (!password) throw new Error("Set SEC_PASSWORD before running the example");

const trustedPublicKeyPem = fs.readFileSync(
  new URL("../../keys/sec-public.pem", import.meta.url),
  "utf8",
);

function reportsFor(username) {
  return createSecRuntime({
    username,
    password,
    trustedPublicKeyPem,
  }).import(new URL("./src/reports.sec.bin", import.meta.url));
}

const viewer = reportsFor("viewer");
const editor = reportsFor("editor");
const admin = reportsFor("admin");

console.log("viewer can read:", await viewer.viewReport());
console.log("editor can create:", await editor.createReport("Q2"));
console.log("admin can delete:", await admin.deleteReport("Q1"));

try {
  await viewer.createReport("Q2");
} catch (error) {
  console.log("viewer create denied:", error.message);
}
