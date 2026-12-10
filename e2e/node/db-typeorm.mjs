// TypeORM on sql.js (impl node-typeorm). Run: node db-typeorm.mjs --db f.db write --rows 3 --tag T | read
import "reflect-metadata";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { XWingHPKEError, Keyring } from "xwing-hpke";
import { encryptedTransformer } from "xwing-hpke/typeorm";
import initSqlJs from "sql.js";
import { DataSource, EntitySchema } from "typeorm";

const DDL = "CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, profile TEXT)";
const { values: a, positionals } = parseArgs({
  allowPositionals: true,
  options: { db: { type: "string" }, rows: { type: "string" }, tag: { type: "string" } },
});
const keyring = Keyring.fromEnv();
const Person = new EntitySchema({
  name: "Person",
  tableName: "people",
  columns: {
    id: { type: Number, primary: true, generated: true },
    name: { type: "text", nullable: true },
    ssn: { type: "text", nullable: true, transformer: encryptedTransformer({ keyring, aad: ["people", "ssn"], mode: "text" }) },
    profile: { type: "text", nullable: true, transformer: encryptedTransformer({ keyring, aad: ["people", "profile"], mode: "json" }) },
  },
});

try {
  const SQL = await initSqlJs();
  const ds = new DataSource({
    type: "sqljs",
    driver: SQL,
    database: existsSync(a.db) ? readFileSync(a.db) : undefined,
    entities: [Person],
    synchronize: false,
  });
  await ds.initialize();
  await ds.query(DDL);
  const repo = ds.getRepository(Person);
  if (positionals[0] === "write") {
    const n = Number(a.rows);
    for (let i = 0; i < n; i++) {
      await repo.insert({ name: `${a.tag}-${i}`, ssn: `${a.tag}-ssn-${i}`, profile: { impl: a.tag, i } });
    }
    writeFileSync(a.db, ds.sqljsManager.exportDatabase());
    console.log(JSON.stringify({ impl: "node-typeorm", wrote: n }));
  } else {
    const rows = await repo.find({ order: { id: "ASC" } });
    console.log(JSON.stringify(rows.map((r) => ({ id: r.id, name: r.name, ssn: r.ssn, profile: r.profile }))));
  }
} catch (e) {
  console.error(`error: ${e instanceof XWingHPKEError ? e.code : e?.code ?? e?.message}`);
  process.exit(1);
}
