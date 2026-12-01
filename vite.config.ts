import { defineConfig } from "vite-plus";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { playwright } from "vite-plus/test/browser-playwright";
import { readFile } from "node:fs/promises";
import { basename, join } from "node:path";

// Both projects run the built package (`pkg/`, from `pnpm build`) through the
// same suite, tests/runtime/suite.ts.
export default defineConfig({
  test: {
    projects: [
      {
        plugins: [
          cloudflareTest({
            miniflare: {
              compatibilityDate: "2026-09-02",
              // Wrangler's default rule: importing a .wasm gives a WebAssembly.Module.
              modulesRules: [{ type: "CompiledWasm", include: ["**/*.wasm"] }],
              // workerd has no filesystem; the fixtures arrive as ArrayBuffer bindings.
              dataBlobBindings: {
                MODERNO_P12: "./tests/fixtures/moderno.p12",
                LEGACY_P12: "./tests/fixtures/legacy.p12",
              },
            },
          }),
        ],
        test: { name: "workerd", include: ["tests/workerd/**/*.test.ts"] },
      },
      {
        test: {
          name: "browser",
          include: ["tests/browser/**/*.test.ts"],
          browser: {
            enabled: true,
            headless: true,
            provider: playwright(),
            instances: [{ browser: "chromium" }, { browser: "firefox" }],
            // Vite rightly refuses to serve .p12 files, so the page asks the
            // runner for a fixture by name; only files in tests/fixtures.
            commands: {
              readFixture: async (_ctx, name: string) =>
                (
                  await readFile(join(import.meta.dirname, "tests/fixtures", basename(name)))
                ).toString("base64"),
            },
          },
        },
      },
    ],
  },
});
