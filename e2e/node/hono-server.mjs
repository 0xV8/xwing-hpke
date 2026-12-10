// Hono on @hono/node-server behind xwing-hpke/fetch (impl node-hono). Run: PORT=8080 node hono-server.mjs
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { withXWingHPKE } from "xwing-hpke/fetch";
import { options, port } from "./common.mjs";

const IMPL = "node-hono";
const app = new Hono();
app.get("/healthz", (c) => c.text("ok"));
app.post("/echo", async (c) => {
  const body = Buffer.from(await c.req.arrayBuffer());
  return c.json({ echo: JSON.parse(body.toString("utf8")), server: IMPL, len: body.length });
});
app.get("/echo", (c) => c.json({ query: c.req.query(), server: IMPL }));
serve({ fetch: withXWingHPKE(app.fetch, options()), port: port(), hostname: "127.0.0.1" });
