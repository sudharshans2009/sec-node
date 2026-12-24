import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const sourceDirectory = path.join(root, "src");
const outputDirectory = path.join(root, "dist/secure");

fs.mkdirSync(outputDirectory, { recursive: true });
for (const file of fs.readdirSync(sourceDirectory)) {
  if (file.endsWith(".sec.js")) {
    fs.copyFileSync(
      path.join(sourceDirectory, file),
      path.join(outputDirectory, file),
    );
  }
}
