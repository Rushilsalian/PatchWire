import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "@patchwire/shared": fileURLToPath(new URL("./packages/shared/src/index.ts", import.meta.url)),
      "@patchwire/llm": fileURLToPath(new URL("./packages/llm/src/index.ts", import.meta.url))
    }
  },
  test: {
    include: ["apps/*/src/**/*.test.ts", "packages/*/src/**/*.test.ts", "tests/**/*.test.ts"],
    environment: "node"
  }
});
