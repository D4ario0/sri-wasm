import { env } from "cloudflare:workers";
import wasm from "../../pkg/sri_wasm_bg.wasm";
import { initSync } from "../../pkg/sri_wasm.js";
import { runtimeSuite } from "../runtime/suite";

// As in a deployed Worker: the .wasm import is already a compiled module, and
// the fixtures arrive as data bindings (workerd has no filesystem).
runtimeSuite("workerd", async () => {
  initSync({ module: wasm });
  return { moderno: env.MODERNO_P12, legacy: env.LEGACY_P12 };
});
