// Fastify behind xwing-hpke/fastify (impl node-fastify). Run: PORT=8080 node fastify-server.mjs
import Fastify from "fastify";
import { xwingHPKEPlugin } from "xwing-hpke/fastify";
import { options, port } from "./common.mjs";

const IMPL = "node-fastify";
const app = Fastify({ logger: false });
await app.register(xwingHPKEPlugin, options());
app.get("/healthz", async (_req, reply) => reply.type("text/plain").send("ok"));
app.post("/echo", async (req) => ({ echo: req.body, server: IMPL, len: Number(req.headers["content-length"]) }));
app.get("/echo", async (req) => ({ query: { ...req.query }, server: IMPL }));
await app.listen({ port: port(), host: "127.0.0.1" });
