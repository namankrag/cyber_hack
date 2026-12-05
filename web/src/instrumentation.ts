/**
 * Startup validation (M6/M93): misconfiguration fails the server at boot
 * with a clear message instead of silently degrading at request time.
 */
export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    await import("./instrumentation-node");
  }
}
