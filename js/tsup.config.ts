import { defineConfig } from "tsup";

// ESM keeps the @noble packages external; CJS bundles @noble/ed25519 and @noble/post-quantum
// (with the @noble/hashes and @noble/curves 2.x it imports), which ship as ESM only, so
// `require("signafaide")` works on Node 20 and later.
export default defineConfig([
  {
    entry: { index: "src/index.ts", core: "src/core.ts", otel: "src/otel.ts", cli: "src/bin.ts" },
    format: ["esm"],
    dts: { entry: { index: "src/index.ts", core: "src/core.ts", otel: "src/otel.ts" } },
    target: "node20",
    splitting: true,
  },
  {
    entry: { index: "src/index.ts", core: "src/core.ts", otel: "src/otel.ts" },
    format: ["cjs"],
    dts: true,
    target: "node20",
    noExternal: [/^@noble\//],
  },
]);
