// createFetch client (impl node-fetch). H1-H7 per Contract 06 section 2.1.
// Run: node client.mjs --base-url http://127.0.0.1:8080 --scenario H1 --public-key-file pk
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { XWingHPKEError, PublicKey, REQUEST_HEADER, sealRequest } from "xwing-hpke";
import { createFetch } from "xwing-hpke/fetch";

const IMPL = "node-fetch";
const MARK = "e2e-secret-plaintext-7f3a";
const BODY = Buffer.from(
  JSON.stringify({ msg: MARK, n: 1, nested: { a: [1, 2, 3] }, uni: "héllo 世界" }),
);
const JSONH = { "content-type": "application/json" };
const REJECT = "invalid encrypted request";

const check = (cond, msg) => {
  if (!cond) throw new Error(msg);
};
const flip = (buf) => {
  const b = Buffer.from(buf);
  b[(b.length >> 1) + Math.min(40, b.length >> 2)] ^= 1;
  return b;
};
const rejected = async (res, label) => {
  const text = await res.text();
  check(res.status === 400 && text === REJECT, `${label}: ${res.status} ${JSON.stringify(text)}`);
};

async function h1(base, pk) {
  const f = createFetch({ publicKey: pk });
  const r = await f(`${base}/echo`, { method: "POST", body: BODY, headers: JSONH });
  const v = await r.json();
  check(r.status === 200, `status ${r.status}`);
  check(JSON.stringify(v.echo) === JSON.stringify(JSON.parse(BODY)), `echo mismatch ${JSON.stringify(v)}`);
  check(v.len === BODY.length, `len mismatch ${JSON.stringify(v)}`);
  return `server=${v.server}`;
}
async function h2(base, pk) {
  const f = createFetch({ publicKey: pk });
  const r = await f(`${base}/echo?name=alice&n=7`);
  const v = await r.json();
  check(r.status === 200 && v.query.name === "alice" && v.query.n === "7" && Object.keys(v.query).length === 2, `${r.status} ${JSON.stringify(v)}`);
  return `server=${v.server}`;
}
async function h3(base, pk) {
  const s = sealRequest(pk, "POST", "/echo", BODY, "application/json");
  await rejected(await fetch(`${base}/echo`, { method: "POST", body: flip(s.body), headers: s.headers }), "POST");
  const g = sealRequest(pk, "GET", "/echo?name=x");
  const q = flip(Buffer.from(g.headers[REQUEST_HEADER], "base64"));
  await rejected(await fetch(`${base}/echo?name=x`, { headers: { [REQUEST_HEADER]: q.toString("base64") } }), "GET");
  return "POST and GET tamper rejected";
}
async function h4(base, pk) {
  const s = sealRequest(pk, "POST", "/echo", BODY, "application/json");
  const send = () => fetch(`${base}/echo`, { method: "POST", body: s.body, headers: s.headers });
  const r1 = await send();
  const body = Buffer.from(await r1.arrayBuffer());
  check(r1.status === 200, `first send ${r1.status}`);
  s.openResponse(r1.status, body);
  await rejected(await send(), "replay");
  return "200 then 400";
}
async function h5(base) {
  const r = await fetch(`${base}/echo`, { method: "POST", body: BODY, headers: JSONH });
  await rejected(r, "plaintext");
  return "plaintext refused with 400";
}
async function h6(base) {
  const r = await fetch(`${base}/.well-known/xwing-hpke-keys`);
  check(r.status === 200, `well-known ${r.status}`);
  const doc = await r.json();
  const entry = doc.keys.find((k) => k.id === doc.primary);
  const pk = PublicKey.fromText(entry.public_key);
  check(pk.id === doc.primary, "advertised id does not match key");
  return h1(base, pk);
}
async function h7(base, pk) {
  const f = createFetch({ publicKey: pk });
  try {
    const r = await f(`${base}/echo`, { method: "POST", body: BODY, headers: JSONH });
    await r.arrayBuffer();
  } catch (e) {
    if (e instanceof XWingHPKEError) return `tampered response rejected: ${e.code}`;
    throw e;
  }
  throw new Error("tampered response was accepted");
}

const SCEN = { H1: h1, H2: h2, H3: h3, H4: h4, H5: h5, H6: h6, H7: h7 };
const { values: a } = parseArgs({
  options: { "base-url": { type: "string" }, scenario: { type: "string" }, "public-key-file": { type: "string" } },
});
let ok = true;
let detail = "";
try {
  const pk = a["public-key-file"] && a.scenario !== "H6" ? PublicKey.fromText(readFileSync(a["public-key-file"], "utf8").trim()) : undefined;
  detail = await SCEN[a.scenario](a["base-url"].replace(/\/$/, ""), pk);
} catch (e) {
  ok = false;
  detail = `${e?.constructor?.name}: ${e?.message}`;
}
console.log(JSON.stringify({ client: IMPL, scenario: a.scenario, ok, detail }));
process.exit(ok ? 0 : 1);
