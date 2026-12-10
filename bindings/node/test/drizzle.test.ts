import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/sql-js";
import { integer, sqliteTable } from "drizzle-orm/sqlite-core";
import initSqlJs from "sql.js";
import { describe, expect, it } from "vitest";
import { encryptedBytes, encryptedJson, encryptedText } from "../ts/src/drizzle.js";
import { Keyring, SecretKey } from "../ts/src/index.js";
import { expectCode } from "./helpers.js";

const sk = SecretKey.generate();
const ring = new Keyring([sk]);

function people(keyring: Keyring) {
  return sqliteTable("people", {
    id: integer("id").primaryKey({ autoIncrement: true }),
    ssn: encryptedText("ssn", { keyring, aad: ["people", "ssn"] }),
    photo: encryptedBytes("photo", { keyring, aad: ["people", "photo"] }),
    profile: encryptedJson<{ tags: string[] }>("profile", { keyring, aad: ["people", "profile", "v1"] }),
  });
}

const DDL = "create table people (id integer primary key autoincrement, ssn text, photo blob, profile text)";

describe("drizzle on sql.js", () => {
  it("round trips, stores ciphertext and keeps NULL", async () => {
    const SQL = await initSqlJs();
    const sqlite = new SQL.Database();
    sqlite.run(DDL);
    const db = drizzle(sqlite);
    const t = people(ring);
    await db.insert(t).values({ ssn: "123-45-6789", photo: Buffer.from([1, 2, 3]), profile: { tags: ["x"] } });
    await db.insert(t).values({ ssn: null, photo: null, profile: null });
    const rows = await db.select().from(t).orderBy(t.id);
    expect(rows[0]?.ssn).toBe("123-45-6789");
    expect(Buffer.from(rows[0]?.photo as Buffer)).toEqual(Buffer.from([1, 2, 3]));
    expect(rows[0]?.profile).toEqual({ tags: ["x"] });
    expect(rows[1]).toMatchObject({ ssn: null, photo: null, profile: null });
    const raw = sqlite.exec("select ssn, profile from people where id = 1")[0]?.values[0] as string[];
    expect(raw[0]).toMatch(/^pqe1m:/);
    expect(raw[0]).not.toContain("123");
    expect(raw[1]).toMatch(/^pqe1m:/);
    expect(await db.select().from(t).where(eq(t.ssn, "123-45-6789"))).toHaveLength(0);
  });

  it("rotation, cross-column copy and encrypt-only keyrings", async () => {
    const SQL = await initSqlJs();
    const sqlite = new SQL.Database();
    sqlite.run(DDL);
    await drizzle(sqlite)
      .insert(people(ring))
      .values({ ssn: "old", photo: null, profile: { tags: [] } });
    const rotated = new Keyring([SecretKey.generate(), sk]);
    const db2 = drizzle(sqlite);
    const t2 = people(rotated);
    await db2.insert(t2).values({ ssn: "new", photo: null, profile: null });
    expect((await db2.select().from(t2).orderBy(t2.id)).map((r) => r.ssn)).toEqual(["old", "new"]);
    sqlite.run("update people set profile = ssn where id = 1");
    await expect(db2.select().from(t2)).rejects.toMatchObject({ code: "decryption_failed" });
    sqlite.run("update people set profile = null");
    const writer = people(new Keyring([sk.publicKey]));
    const db3 = drizzle(sqlite);
    await db3.insert(writer).values({ ssn: "w", photo: null, profile: null });
    await expect(db3.select().from(writer)).rejects.toMatchObject({ code: "unknown_key" });
  });

  it("requires aad", () => {
    expectCode(() => encryptedText("c", { keyring: ring } as never), "invalid_argument");
  });

  it("errors raised while binding or writing never contain the plaintext", async () => {
    const SQL = await initSqlJs();
    const sqlite = new SQL.Database();
    sqlite.run(DDL);
    const db = drizzle(sqlite);
    const t = people(ring);
    const secret = "PLAINTEXT-SSN-123-45-6789";
    await db.insert(t).values({ id: 1, ssn: secret, photo: null, profile: null });
    for (const attempt of [
      () => db.insert(t).values({ id: 2, ssn: { value: secret } as never, photo: null, profile: null }),
      () => db.insert(t).values({ id: 3, ssn: secret, photo: secret as never, profile: null }),
      () => db.insert(t).values({ id: 1, ssn: secret, photo: null, profile: null }),
    ]) {
      const err = (await attempt().then(
        () => undefined,
        (e: unknown) => e,
      )) as Error | undefined;
      expect(err, "the write must fail").toBeDefined();
      expect(JSON.stringify({ message: err?.message, text: String(err), ...(err as object) })).not.toContain(secret);
      expect(String(err?.stack)).not.toContain(secret);
      expect(String((err as { cause?: unknown })?.cause ?? "")).not.toContain(secret);
    }
  });
});
