import { commands } from "vite-plus/test/browser";
import init from "../../pkg/sri_wasm.js";
import wasmUrl from "../../pkg/sri_wasm_bg.wasm?url";
import { runtimeSuite } from "../runtime/suite";

declare module "vite-plus/test/browser" {
  interface BrowserCommands {
    /** Base64 of tests/fixtures/<name>, read by the runner (see vite.config.ts). */
    readFixture: (name: string) => Promise<string>;
  }
}

const fixture = async (name: string) =>
  Uint8Array.from(atob(await commands.readFixture(name)), (c) => c.charCodeAt(0)).buffer;

// As in a browser app: the .wasm is fetched by URL and compiled by init().
runtimeSuite("the browser", async () => {
  await init({ module_or_path: wasmUrl });
  return { moderno: await fixture("moderno.p12"), legacy: await fixture("legacy.p12") };
});
