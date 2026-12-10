import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // threads exit normally, which lets the instrumented native glue flush its coverage data
    pool: "threads",
    coverage: {
      provider: "v8",
      include: ["ts/src/**/*.ts"],
      reporter: ["text", "json-summary"],
      thresholds: { lines: 100, branches: 100, functions: 100, statements: 100 },
    },
  },
});
