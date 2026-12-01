/// <reference types="@cloudflare/vitest-plugin/types" />
export {};

declare global {
  namespace Cloudflare {
    interface Env {
      readonly MODERNO_P12: ArrayBuffer;
      readonly LEGACY_P12: ArrayBuffer;
    }
  }
}

declare module "*.wasm" {
  const module: WebAssembly.Module;
  export default module;
}
