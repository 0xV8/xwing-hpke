import { readFileSync } from "node:fs";
import { expect } from "vitest";
import { XWingHPKEError } from "../ts/src/index.js";

export const vectors = JSON.parse(readFileSync(new URL("../../../test-vectors/v1.json", import.meta.url), "utf8")) as {
  keyring: string;
  http: { now: number; window_secs: number };
  keys: { secret_keys: string[]; unknown_secret_key: string; public_keys: string[]; key_ids: string[] };
  vectors: Record<string, unknown>[];
};

/** Asserts that `fn` throws an XWingHPKEError with `code`. */
export function expectCode(fn: () => unknown, code: string): void {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(XWingHPKEError);
    expect((err as XWingHPKEError).code).toBe(code);
    return;
  }
  expect.unreachable(`expected XWingHPKEError ${code}`);
}

export async function expectCodeAsync(fn: () => Promise<unknown>, code: string): Promise<void> {
  try {
    await fn();
  } catch (err) {
    expect(err).toBeInstanceOf(XWingHPKEError);
    expect((err as XWingHPKEError).code).toBe(code);
    return;
  }
  expect.unreachable(`expected XWingHPKEError ${code}`);
}

/** Asserts that a raw native call throws an error whose `.code` is `code`. */
export function expectNativeCode(fn: () => unknown, code: string): void {
  try {
    fn();
  } catch (err) {
    expect((err as { code?: string }).code).toBe(code);
    return;
  }
  expect.unreachable(`expected native error ${code}`);
}
