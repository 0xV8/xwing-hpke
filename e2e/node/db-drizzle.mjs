// Drizzle on sql.js, writing the SQLite file (impl node-drizzle).
// Run: node db-drizzle.mjs --db f.db write --rows 3 --tag T | read
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { drizzle } from "drizzle-orm/sql-js";
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";
import { Keyring, XWingHPKEError } from "xwing-hpke";
import { encryptedJson, encryptedText } from "xwing-hpke/drizzle";
import initSqlJs from "sql.js";

const DDL = "CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, profile TEXT)";
const { values: a, positionals } = parseArgs({
  allowPositionals: true,
  options: { db: { type: "string" }, rows: { type: "string" }, tag: { type: "string" } },
});
const keyring = Keyring.fromEnv();
const people = sqliteTable("people", {
  id: integer("id").primaryKey(),
  name: text("name"),
  ssn: encryptedText("ssn", { keyring, aad: ["people", "ssn"] }),
  profile: encryptedJson("profile", { keyring, aad: ["people", "profile"] }),
});

try {
  const SQL = await initSqlJs();
  const sqlite = existsSync(a.db) ? new SQL.Database(readFileSync(a.db)) : new SQL.Database();
  sqlite.run(DDL);
  const db = drizzle(sqlite);
  if (positionals[0] === "write") {
    const n = Number(a.rows);
    for (let i = 0; i < n; i++) {
      await db.insert(people).values({ name: `${a.tag}-${i}`, ssn: `${a.tag}-ssn-${i}`, profile: { impl: a.tag, i } });
    }
    writeFileSync(a.db, Buffer.from(sqlite.export()));
    console.log(JSON.stringify({ impl: "node-drizzle", wrote: n }));
  } else {
    const rows = await db.select().from(people).orderBy(people.id);
    console.log(JSON.stringify(rows.map((r) => ({ id: r.id, name: r.name, ssn: r.ssn, profile: r.profile }))));
  }
} catch (e) {
  console.error(`error: ${e instanceof XWingHPKEError ? e.code : e?.message}`);
  process.exit(1);
}
