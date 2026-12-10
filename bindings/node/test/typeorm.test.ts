import "reflect-metadata";
import initSqlJs from "sql.js";
import { DataSource, EntitySchema } from "typeorm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DataKey, Keyring, SecretKey } from "../ts/src/index.js";
import { encryptedTransformer } from "../ts/src/typeorm.js";
import { expectCode } from "./helpers.js";

interface Person {
  id: number;
  ssn: string | null;
  photo: Buffer | null;
  profile: { tags: string[] } | null;
}

const sk = SecretKey.generate();
const ring = new Keyring([sk]);

function schema(keyring: Keyring, ssnColumn = "ssn", name = "people"): EntitySchema<Person> {
  return new EntitySchema<Person>({
    name,
    tableName: name,
    columns: {
      id: { type: Number, primary: true, generated: true },
      ssn: {
        name: ssnColumn,
        type: "text",
        nullable: true,
        transformer: encryptedTransformer({ keyring, aad: [name, "ssn"], mode: "text" }),
      },
      photo: {
        type: "blob",
        nullable: true,
        transformer: encryptedTransformer({ keyring, aad: [name, "photo"], mode: "binary" }),
      },
      profile: {
        type: "text",
        nullable: true,
        transformer: encryptedTransformer({ keyring, aad: [name, "profile", "v1"], mode: "json" }),
      },
    },
  });
}

describe("typeorm on sql.js", () => {
  let SQL: Awaited<ReturnType<typeof initSqlJs>>;
  const sources: DataSource[] = [];
  beforeAll(async () => {
    SQL = await initSqlJs();
  });
  afterAll(async () => {
    await Promise.all(sources.map((s) => s.destroy()));
  });

  async function open(keyring: Keyring, entity = schema(keyring)): Promise<DataSource> {
    const ds = new DataSource({ type: "sqljs", driver: SQL, entities: [entity], synchronize: true });
    sources.push(ds);
    return ds.initialize();
  }

  it("round trips, stores ciphertext, and keeps NULL", async () => {
    const ds = await open(ring);
    const repo = ds.getRepository<Person>("people");
    const saved = await repo.save({ ssn: "123-45-6789", photo: Buffer.from([9, 8, 7]), profile: { tags: ["a"] } });
    await repo.save({ ssn: null, photo: null, profile: null });
    const [first, second] = await repo.find({ order: { id: "ASC" } });
    expect(first?.ssn).toBe("123-45-6789");
    expect(Buffer.from(first?.photo as Buffer)).toEqual(Buffer.from([9, 8, 7]));
    expect(first?.profile).toEqual({ tags: ["a"] });
    expect(second).toMatchObject({ ssn: null, photo: null, profile: null });
    const raw = (await ds.query("select ssn, photo, profile from people where id = ?", [saved.id])) as Record<
      string,
      unknown
    >[];
    expect(String(raw[0]?.ssn)).toMatch(/^pqe1m:/);
    expect(String(raw[0]?.ssn)).not.toContain("123");
    expect(String(raw[0]?.profile)).toMatch(/^pqe1m:/);
  });

  it("rotation: old rows stay readable after a new primary", async () => {
    const ds = await open(ring);
    await ds.getRepository<Person>("people").save({ ssn: "old", photo: null, profile: null });
    const rotated = new Keyring([SecretKey.generate(), sk]);
    const ds2 = new DataSource({
      type: "sqljs",
      driver: SQL,
      database: ds.sqljsManager.exportDatabase(),
      entities: [schema(rotated)],
      synchronize: false,
    });
    sources.push(ds2);
    await ds2.initialize();
    const repo2 = ds2.getRepository<Person>("people");
    expect((await repo2.find())[0]?.ssn).toBe("old");
    await repo2.save({ ssn: "new", photo: null, profile: null });
    expect((await repo2.find({ order: { id: "ASC" } })).map((p) => p.ssn)).toEqual(["old", "new"]);
  });

  it("copying a value to another column fails to decrypt", async () => {
    const ds = await open(ring);
    const repo = ds.getRepository<Person>("people");
    await repo.save({ ssn: "secret", photo: null, profile: { tags: [] } });
    await ds.query("update people set profile = ssn");
    await expect(repo.find()).rejects.toMatchObject({ code: "decryption_failed" });
  });

  // N2-6: reads raise unknown_key in every ORM, and so does a save() that reads the row first
  it("an encrypt-only keyring can insert and update; save() and reads raise unknown_key", async () => {
    const writer = new Keyring([sk.publicKey]);
    const ds = await open(writer);
    const repo = ds.getRepository<Person>("people");
    const inserted = await repo.insert({ ssn: "w", photo: null, profile: null });
    const id = Number(inserted.identifiers[0]?.id);
    await repo.update({ id }, { ssn: "changed" });
    const raw = (await ds.query("select ssn from people where id = ?", [id])) as { ssn: string }[];
    expect(raw[0]?.ssn).toMatch(/^pqe1m:/);
    await expect(repo.save({ id, ssn: "again" })).rejects.toMatchObject({ code: "unknown_key" });
    await expect(repo.find()).rejects.toMatchObject({ code: "unknown_key" });
  });

  it("reads with a keyring that lacks the row's key raise unknown_key", async () => {
    const ds = await open(ring);
    await ds.getRepository<Person>("people").save({ ssn: "x", photo: null, profile: null });
    const foreign = new DataSource({
      type: "sqljs",
      driver: SQL,
      database: ds.sqljsManager.exportDatabase(),
      entities: [schema(new Keyring([SecretKey.generate()]))],
      synchronize: false,
    });
    sources.push(foreign);
    await foreign.initialize();
    await expect(foreign.getRepository<Person>("people").find()).rejects.toMatchObject({ code: "unknown_key" });
  });

  // "No plaintext in ORM or driver errors": a bind failure must not echo the plaintext
  it("errors raised while binding or writing never contain the plaintext", async () => {
    const ds = await open(ring);
    const repo = ds.getRepository<Person>("people");
    const secret = "PLAINTEXT-SSN-123-45-6789";
    await repo.insert({ id: 1, ssn: secret, photo: null, profile: null });
    for (const attempt of [
      () => repo.insert({ ssn: { value: secret } as never, photo: null, profile: null }),
      () => repo.insert({ ssn: secret, photo: secret as never, profile: null }),
      () => repo.insert({ id: 1, ssn: secret, photo: null, profile: null }),
    ]) {
      const err = (await attempt().then(
        () => undefined,
        (e: unknown) => e,
      )) as Error | undefined;
      expect(err, "the write must fail").toBeDefined();
      expect(JSON.stringify({ message: err?.message, text: String(err), ...(err as object) })).not.toContain(secret);
      expect(String(err?.stack)).not.toContain(secret);
    }
  });

  it("equality filters on an encrypted column never match (randomised ciphertext)", async () => {
    const ds = await open(ring);
    const repo = ds.getRepository<Person>("people");
    await repo.save({ ssn: "findme", photo: null, profile: null });
    expect(await repo.find({ where: { ssn: "findme" } })).toHaveLength(0);
  });

  it("supports data-key keyrings", async () => {
    const dkRing = new Keyring([sk, DataKey.generate()]);
    const ds = await open(dkRing);
    const repo = ds.getRepository<Person>("people");
    await repo.save({ ssn: "f", photo: null, profile: null });
    const raw = (await ds.query("select ssn from people")) as { ssn: string }[];
    expect(raw[0]?.ssn).toMatch(/^pqe1f:/);
    expect((await repo.find())[0]?.ssn).toBe("f");
  });

  it("expectCode is wired", () => {
    expectCode(() => encryptedTransformer({ keyring: ring, aad: ["t"], mode: "text" }), "invalid_argument");
  });
});
