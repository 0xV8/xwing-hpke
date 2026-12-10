// Express behind xwing-hpke/express (impl node-express). Run: PORT=8080 node express-server.mjs
import express from "express";
import { xwingHPKE } from "xwing-hpke/express";
import { options, port } from "./common.mjs";

const IMPL = "node-express";
const app = express();
app.use(xwingHPKE(options())); // before the body parsers
app.use(express.json());
app.get("/healthz", (_req, res) => res.type("text/plain").send("ok"));
app.post("/echo", (req, res) =>
  // the adapter sets content-length to the decrypted body length
  res.json({ echo: req.body, server: IMPL, len: Number(req.headers["content-length"]) }),
);
app.get("/echo", (req, res) => res.json({ query: { ...req.query }, server: IMPL }));
app.listen(port(), "127.0.0.1");
