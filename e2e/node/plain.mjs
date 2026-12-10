// Plain-API program (impl node-plain): seal/open byte-compatible with the CLI.
// Run: node plain.mjs seal --public-key-file pk --in x --out y [--aad A --context C] | open --in y --out z
import assert from "node:assert";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { parseArgs } from "node:util";
import { Keyring, XWingHPKEError, PublicKey } from "xwing-hpke";

// require() and import() must hand out the same module instance.
const cjs = createRequire(import.meta.url)("xwing-hpke");
assert.strictEqual(cjs.Keyring, Keyring, "CJS and ESM entry points differ");

const { values: a, positionals } = parseArgs({
  allowPositionals: true,
  options: { "public-key-file": { type: "string" }, in: { type: "string" }, out: { type: "string" }, dir: { type: "string" }, aad: { type: "string", default: "" }, context: { type: "string", default: "" } },
});
// J1 (Contract 06 amendment): the shared JSON profile through the binding's own JSON helpers.
const J_AAD = "j1";
const J_CTX = "xwing-hpke:j1";
const LEAF = "\u{1D11E}\u{1F600} end";
const deepValue = () => {
  let v = [LEAF];
  for (let i = 1; i < 512; i++) v = [v];
  return v;
};
const isDeepValue = (v) => {
  for (let i = 1; i < 512; i++) {
    if (!Array.isArray(v) || v.length !== 1) return false;
    v = v[0];
  }
  return Array.isArray(v) && v.length === 1 && v[0] === LEAF;
};
const code = (e) => (e instanceof XWingHPKEError ? e.code : `${e?.constructor?.name}: ${e?.message}`);

if (positionals[0] === "json-write") {
  const ring = Keyring.fromEnv();
  writeFileSync(`${a.dir}/deep.pqe`, ring.encryptJson(deepValue(), J_AAD, J_CTX));
  writeFileSync(`${a.dir}/dup.pqe`, ring.encryptText(Buffer.from('{"k":"first","k":"last"}'), J_AAD, J_CTX));
  writeFileSync(`${a.dir}/deep513.pqe`, ring.encryptText(Buffer.from(`${"[".repeat(513)}1${"]".repeat(513)}`), J_AAD, J_CTX));
  let tooDeep = 1;
  for (let i = 0; i < 513; i++) tooDeep = [tooDeep];
  try {
    ring.encryptJson(tooDeep, J_AAD, J_CTX);
    console.error("error: depth-513 write accepted");
    process.exit(1);
  } catch (e) {
    if (code(e) !== "invalid_argument") {
      console.error(`error: depth-513 write gave ${code(e)}`);
      process.exit(1);
    }
  }
  console.log(JSON.stringify({ impl: "node-plain", wrote: 3 }));
  process.exit(0);
}
if (positionals[0] === "json-read") {
  const ring = Keyring.fromEnv();
  const get = (n) => readFileSync(`${a.dir}/${n}`, "utf8");
  const problems = [];
  try {
    if (!isDeepValue(ring.decryptJson(get("deep.pqe"), J_AAD, J_CTX))) problems.push("deep: value differs");
    if (JSON.stringify(ring.decryptJson(get("dup.pqe"), J_AAD, J_CTX)) !== '{"k":"last"}') problems.push("dup: last key did not win");
  } catch (e) {
    problems.push(`deep/dup: ${code(e)}`);
  }
  try {
    ring.decryptJson(get("deep513.pqe"), J_AAD, J_CTX);
    problems.push("deep513: accepted");
  } catch (e) {
    if (code(e) !== "invalid_format") problems.push(`deep513: ${code(e)}`);
  }
  const ok = problems.length === 0;
  console.log(JSON.stringify({ reader: "node-plain", ok, detail: ok ? "depth 512, duplicate keys, 513 refused" : problems.join("; ") }));
  process.exit(ok ? 0 : 1);
}
try {
  const data = readFileSync(a.in);
  let out;
  if (positionals[0] === "seal") {
    const pk = PublicKey.fromText(readFileSync(a["public-key-file"], "utf8").trim());
    // PublicKey has no sealText in Node: a public-only keyring produces the armor.
    out = Buffer.from(new Keyring([pk]).encryptText(data, a.aad, a.context));
  } else if (positionals[0] === "open") {
    out = Keyring.fromEnv().decryptText(data.toString("utf8").trim(), a.aad, a.context);
  } else throw new Error("usage: plain.mjs (seal|open) ...");
  writeFileSync(a.out, out);
} catch (e) {
  console.error(`error: ${e instanceof XWingHPKEError ? e.code : e.message}`);
  process.exit(1);
}
