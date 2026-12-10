// Marks each compiled tree with its module format, and makes the ESM entry points thin
// re-exports of the CommonJS build: both module systems then share one set of classes, one
// handle registry, one error class and one default replay store.
import { mkdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const entries = ["index", "express", "fastify", "fetch", "typeorm", "drizzle"];

writeFileSync("dist/cjs/package.json", `${JSON.stringify({ type: "commonjs" })}\n`);
mkdirSync("dist/esm", { recursive: true });
writeFileSync("dist/esm/package.json", `${JSON.stringify({ type: "module" })}\n`);

for (const entry of entries) {
  const exported = require(`../dist/cjs/${entry}.js`);
  const names = Object.keys(exported).filter((n) => n !== "default" && n !== "__esModule");
  const lines = [`import cjs from "../cjs/${entry}.js";`];
  for (const name of names) lines.push(`export const ${name} = cjs.${name};`);
  if ("default" in exported) lines.push("export default cjs.default;");
  writeFileSync(`dist/esm/${entry}.js`, `${lines.join("\n")}\n`);
}
