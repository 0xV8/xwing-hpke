import { describe, expect, it } from "vitest";
import { DataKey, encodeAad, inspect, Keyring, MemoryReplayStore, openRequest, SecretKey } from "../ts/src/index.js";
import { expectCodeAsync, vectors } from "./helpers.js";

type V = Record<string, string | number | (string | number)[] | undefined>;

describe("shared vectors", () => {
  const ring = Keyring.fromText(vectors.keyring);
  for (const v of vectors.vectors as V[]) {
    it(`${v.op} ${v.name}`, async () => {
      const expect_ = v.expect as string;
      const run = async (): Promise<unknown> => {
        switch (v.op) {
          case "decrypt": {
            const aad =
              v.aad_parts !== undefined
                ? encodeAad(v.aad_parts as (string | number)[])
                : Buffer.from(v.aad as string, "hex");
            const out =
              v.input_text !== undefined
                ? ring.decryptText(v.input_text as string, aad, v.context as string)
                : ring.decrypt(Buffer.from(v.input_hex as string, "hex"), aad, v.context as string);
            expect(out.toString("hex")).toBe(v.plaintext_hex);
            return out;
          }
          case "unwrap": {
            const sk = SecretKey.fromText(v.secret_key as string);
            const input =
              v.input_text !== undefined ? (v.input_text as string) : Buffer.from(v.input_hex as string, "hex");
            const dk = DataKey.unwrap(input, sk);
            expect(dk.id).toBe(v.expect_key_id);
            return dk;
          }
          case "load_keyring": {
            const loaded = Keyring.fromText(v.keyring_text as string);
            if (expect_ === "ok") expect(loaded.publicKeys.length).toBeGreaterThan(0);
            return loaded;
          }
          case "open_request": {
            const opened = await openRequest(
              ring,
              v.method as string,
              v.target as string,
              Buffer.from(v.input_hex as string, "hex"),
              {
                now: v.now as number,
                windowSeconds: v.window_secs as number,
                replayStore: new MemoryReplayStore(),
              },
            );
            expect(opened.contentType).toBe(v.content_type);
            expect(opened.body.toString("hex")).toBe(v.plaintext_hex);
            return opened;
          }
          default:
            throw new Error(`unknown vector op ${String(v.op)}`);
        }
      };
      if (expect_ === "ok") {
        await run();
      } else {
        await expectCodeAsync(run, expect_);
      }
    });
  }

  it("inspects every vector input without secrets", () => {
    let inspected = 0;
    for (const v of vectors.vectors as V[]) {
      const input = v.input_text !== undefined ? String(v.input_text) : Buffer.from(String(v.input_hex ?? ""), "hex");
      if (v.op === "load_keyring") continue;
      try {
        const info = inspect(input);
        expect(JSON.stringify(info)).not.toContain("pqe1sk");
        expect(info.kind).toMatch(/^[A-Z]$/);
        inspected++;
      } catch (err) {
        // malformed inputs are rejected with a code, never a crash
        expect((err as { code?: string }).code).toMatch(/^[a-z_]+$/);
      }
    }
    expect(inspected).toBeGreaterThan(20);
    const m = vectors.vectors.find((x) => x.name === "m_new_binary") as V;
    expect(inspect(Buffer.from(m.input_hex as string, "hex"))).toMatchObject({ kind: "M", version: 1, suite: 1 });
  });
});
