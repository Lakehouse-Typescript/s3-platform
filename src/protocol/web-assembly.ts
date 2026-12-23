interface WebAssemblyApi {
  readonly Module: new (bytes: Uint8Array) => object;
  readonly Instance: new (module: object) => { readonly exports: unknown };
  validate(bytes: Uint8Array): boolean;
}

// The type library for Node.js has no WebAssembly declarations, and this is all that is needed of them.
const { WebAssembly } = globalThis as unknown as { readonly WebAssembly: WebAssemblyApi };

/** Loads a module in Base64. Returns undefined if the processor lacks the instructions it needs. */
export function loadModule<T>(module: string): T | undefined {
  const bytes = Buffer.from(module, 'base64');
  return WebAssembly.validate(bytes) ? new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports as T : undefined;
}
