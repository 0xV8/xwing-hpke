// Runs before `npm pack` and `npm publish`: the tarball must be complete or the pack fails.
// The root LICENSE and THIRD_PARTY_NOTICES are the single source of truth; the package copies are generated here.
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../", import.meta.url);
const native = ["xwing-hpke.node", "native-binding.d.ts"];
const missing = native.filter((f) => !existsSync(new URL(f, root)));
if (missing.length > 0) {
  console.error(`prepack: missing ${missing.join(", ")}. Run "npm run build:native" first.`);
  process.exit(1);
}
// R5: only a binary without build-machine paths may ship, whatever built it.
const check = spawnSync(
  fileURLToPath(new URL("../../../scripts/check-no-local-paths.sh", import.meta.url)),
  [fileURLToPath(new URL("xwing-hpke.node", root))],
  { encoding: "utf8" },
);
if (check.status !== 0) {
  console.error(`prepack: xwing-hpke.node contains local paths. Rebuild with "npm run build:native".\n${check.stderr}`);
  process.exit(1);
}
for (const name of ["LICENSE", "THIRD_PARTY_NOTICES"]) {
  copyFileSync(new URL(`../../../${name}`, import.meta.url), new URL(name, root));
}
execFileSync("npm", ["run", "build:ts"], { cwd: root, stdio: "inherit" });
