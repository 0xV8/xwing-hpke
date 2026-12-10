// Gate (Contract 02 "Source distributions build outside the repo", Contract 05 Node row):
//   1. `npm pack` the package. prepack builds the TypeScript and fails without the native binary.
//   2. Install the tarball and the peers into a temporary project OUTSIDE the repository.
//   3. require() and import() every subpath export, round trip, and check that CJS and ESM share
//      one module instance.
//   4. A copy of the package without the native binary must fail to pack.
// Usage: node scripts/pack-gate.mjs        (prints one JSON line per check, exits non-zero on failure)
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { isDeepStrictEqual } from "node:util";

const root = realpathSync(new URL("../", import.meta.url).pathname);
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const work = realpathSync(mkdtempSync(join(tmpdir(), "pqe-pack-gate-")));
const inRepo = !relative(realpathSync(join(root, "../..")), work).startsWith("..");
if (inRepo) throw new Error(`gate directory ${work} is inside the repository`);

const run = (cmd, args, cwd, extra = {}) =>
  execFileSync(cmd, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], ...extra });
const results = [];
const check = (name, ok, detail = "") => {
  results.push({ name, ok, detail });
  console.log(JSON.stringify({ name, ok, detail }));
};

try {
  // 1. pack
  const packed = JSON.parse(run("npm", ["pack", "--json", "--pack-destination", work], root));
  const tarball = join(work, packed[0].filename);
  const files = packed[0].files.map((f) => f.path);
  const required = [
    "LICENSE",
    "THIRD_PARTY_NOTICES",
    "native.cjs",
    "xwing-hpke.node",
    "dist/cjs/index.js",
    "dist/esm/index.js",
    "package.json",
  ];
  for (const subpath of Object.keys(pkg.exports).filter((k) => k !== "." && k !== "./package.json")) {
    const name = subpath.slice(2);
    required.push(`dist/cjs/${name}.js`, `dist/esm/${name}.js`, `dist/cjs/${name}.d.ts`, `dist/esm/${name}.d.ts`);
  }
  const missing = required.filter((f) => !files.includes(f));
  const stray = files.filter((f) => /^(test|ts|src|coverage)\//.test(f) || f.endsWith(".map") || f.includes(".env"));
  check("tarball contents", missing.length === 0 && stray.length === 0, JSON.stringify({ missing, stray }));

  // 2. install outside the repo
  const project = join(work, "consumer");
  mkdirSync(project);
  writeFileSync(join(project, "package.json"), JSON.stringify({ name: "consumer", private: true }));
  const peers = ["express", "fastify", "typeorm", "drizzle-orm"].map((n) => `${n}@${pkg.devDependencies[n]}`);
  run("npm", ["install", "--no-audit", "--no-fund", tarball, ...peers], project);

  // The packaged notices are byte-identical to the root file, and the shipped binary has no local paths.
  const installed = join(project, "node_modules", pkg.name);
  const sameNotices = readFileSync(join(installed, "THIRD_PARTY_NOTICES")).equals(
    readFileSync(join(root, "../../THIRD_PARTY_NOTICES")),
  );
  check("THIRD_PARTY_NOTICES matches the root file", sameNotices);
  const paths = spawnSync(join(root, "../../scripts/check-no-local-paths.sh"), [join(installed, "xwing-hpke.node")], {
    encoding: "utf8",
  });
  check("no local paths in xwing-hpke.node", paths.status === 0, paths.stderr.slice(0, 500));

  // 3. require and import every subpath
  cpSync(join(root, "scripts/consumer/check.cjs"), join(project, "check.cjs"));
  cpSync(join(root, "scripts/consumer/check.mjs"), join(project, "check.mjs"));
  const cjs = JSON.parse(run(process.execPath, ["check.cjs"], project));
  const esm = JSON.parse(run(process.execPath, ["check.mjs"], project));
  const fns = ["function", "function"];
  const common = { express: "function", fastify: "function", typeorm: "function", fetch: fns };
  const drizzle = ["function", "function", "function"];
  check(
    "require every subpath",
    isDeepStrictEqual(cjs, {
      plain: "cjs",
      code: "true:invalid_format",
      sealed: "application/vnd.xwing-hpke",
      ...common,
      drizzle,
    }),
    JSON.stringify(cjs),
  );
  check(
    "import every subpath, one module instance",
    isDeepStrictEqual(esm, {
      plain: "esm",
      code: "true:invalid_format",
      mixedOk: true,
      sameClasses: true,
      replay: "true:replay_detected",
      ...common,
      drizzle,
    }),
    JSON.stringify(esm),
  );

  // 4. a checkout without the native binary must not pack
  const bare = join(work, "bare");
  mkdirSync(bare);
  for (const f of [
    "package.json",
    "native.cjs",
    "native.d.cts",
    "scripts",
    "ts",
    "tsconfig.base.json",
    "tsconfig.cjs.json",
    "tsconfig.esm.json",
  ]) {
    cpSync(join(root, f), join(bare, f), { recursive: true });
  }
  const failed = spawnSync("npm", ["pack", "--dry-run"], { cwd: bare, encoding: "utf8" });
  check(
    "pack fails without the native binary",
    failed.status !== 0 && /missing xwing-hpke\.node/.test(failed.stderr),
    `exit ${failed.status}`,
  );
} catch (err) {
  check("gate", false, String(err.stderr ?? err.message ?? err).slice(0, 2000));
} finally {
  rmSync(work, { recursive: true, force: true });
}
process.exit(results.every((r) => r.ok) && results.length === 6 ? 0 : 1);
