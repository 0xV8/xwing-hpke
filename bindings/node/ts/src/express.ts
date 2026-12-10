import type { NextFunction, Request, RequestHandler, Response } from "express";
import { BodyTooLarge, Guard, type Reply, type XWingHPKEOptions } from "./guard.js";
import { native } from "./internal.js";
import { applyInnerHeaders, sealNodeResponse } from "./raw.js";

export type { XWingHPKEOptions } from "./guard.js";

function readStream(req: Request, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        req.pause();
        reject(new BodyTooLarge());
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

/** Drops the bytes already buffered on `req` and every byte that arrives later. */
function discardBody(req: Request): void {
  const push = req.push.bind(req);
  req.push = ((chunk: unknown, encoding?: BufferEncoding) =>
    chunk === null ? push(null) : push(Buffer.alloc(0), encoding)) as typeof req.push;
  while (req.read() !== null) {
    // drain
  }
}

/** Parses an authenticated inner body the way Express body parsers would. */
function parseInner(contentType: string, body: Buffer): unknown {
  const type = contentType.split(";", 1).join("").trim().toLowerCase();
  if (type === "application/json" || type.endsWith("+json")) {
    return body.length === 0 ? {} : JSON.parse(body.toString("utf8"));
  }
  return type.startsWith("text/") ? body.toString("utf8") : body;
}

function send(res: Response, reply: Reply): void {
  res.status(reply.status);
  for (const [name, value] of Object.entries(reply.headers)) res.setHeader(name, value);
  res.end(reply.body);
}

/**
 * Express middleware. Mount it before any body parser: it sets `req.body` from the inner
 * content type (JSON object, text string or Buffer) and marks `req._body = true`.
 */
export function xwingHPKE(options: XWingHPKEOptions): RequestHandler {
  const guard = new Guard(options);
  return (req: Request, res: Response, next: NextFunction): void => {
    const outcome = guard.handle(
      {
        method: req.method,
        target: req.originalUrl,
        header: (name) => req.get(name),
        contentLength: req.headers["content-length"] === undefined ? undefined : Number(req.headers["content-length"]),
        upgrade: (req as { upgrade?: boolean }).upgrade,
      },
      (limit) => readStream(req, limit),
    );
    outcome.then((result) => {
      if (result.kind === "pass") return next();
      if (result.kind === "reply") return send(res, result.reply);
      const { opened } = result;
      // Header-form requests carry no body: whatever the client sent anyway is discarded, so
      // the application can never read unauthenticated bytes from the stream.
      if (native.NativeUtil.isBodyless(req.method)) discardBody(req);
      applyInnerHeaders(req, opened);
      try {
        (req as unknown as { body: unknown }).body = parseInner(opened.contentType, opened.body);
      } catch {
        return send(res, guard.invalidInnerBody());
      }
      (req as unknown as { _body: boolean })._body = true;
      sealNodeResponse(req, res, opened);
      return next();
    }, next);
  };
}
