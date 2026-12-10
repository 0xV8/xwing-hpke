import { Readable } from "node:stream";
import type { FastifyInstance } from "fastify";
import type { OpenedForApp } from "./guard.js";
import { BodyTooLarge, Guard, type XWingHPKEOptions } from "./guard.js";
import { applyInnerHeaders, sealNodeResponse } from "./raw.js";

export type { XWingHPKEOptions } from "./guard.js";

async function readStream(stream: Readable, limit: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stream) {
    const bytes = chunk as Buffer;
    size += bytes.length;
    if (size > limit) throw new BodyTooLarge();
    chunks.push(bytes);
  }
  return Buffer.concat(chunks);
}

/**
 * Fastify plugin. Register it on the root instance before routes; it decrypts requests,
 * lets Fastify's own parsers see the inner content type, and encrypts the response.
 */
function plugin(app: FastifyInstance, options: XWingHPKEOptions, done: (err?: Error) => void): void {
  // HTTP/2 hands the application `reply.raw.stream`, a second raw channel (Contract 02,
  // "No escape hatches"). Only HTTP/1.1 is supported.
  if ((app.initialConfig as { http2?: boolean }).http2 === true) {
    done(new TypeError("xwing-hpke: Fastify with http2: true is not supported (HTTP/1.1 only)"));
    return;
  }
  let guard: Guard;
  try {
    guard = new Guard({ ...options, logger: options?.logger ?? app.log });
  } catch (err) {
    done(err as Error);
    return;
  }
  const opened = new WeakMap<object, OpenedForApp>();

  app.addHook("onRequest", async (request, reply) => {
    const outcome = await guard.handle(
      {
        method: request.method,
        // the target as the client sent it, not the one `rewriteUrl` produced
        target: request.originalUrl,
        header: (name) => request.headers[name.toLowerCase()] as string | undefined,
        contentLength:
          request.headers["content-length"] === undefined ? undefined : Number(request.headers["content-length"]),
        upgrade: (request.raw as { upgrade?: boolean }).upgrade,
      },
      (limit) => readStream(request.raw, limit),
    );
    if (outcome.kind === "pass") return;
    if (outcome.kind === "reply") {
      return reply.code(outcome.reply.status).headers(outcome.reply.headers).send(outcome.reply.body);
    }
    opened.set(request, outcome.opened);
    applyInnerHeaders(request.raw, outcome.opened);
    // Everything Fastify or the application writes, including `reply.raw` and hijacked
    // replies, goes through the sealing layer.
    sealNodeResponse(request.raw, reply.raw, outcome.opened);
    return;
  });

  app.addHook("preParsing", async (request) => {
    const o = opened.get(request);
    return o === undefined ? undefined : Readable.from([o.body]);
  });
  done();
}

// Same effect as fastify-plugin: keep the hooks on the instance the plugin is registered on.
(plugin as unknown as Record<symbol, unknown>)[Symbol.for("skip-override")] = true;
(plugin as unknown as Record<symbol, unknown>)[Symbol.for("fastify.display-name")] = "xwing-hpke";

export const xwingHPKEPlugin = plugin;
export default plugin;
