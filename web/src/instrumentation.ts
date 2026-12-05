/**
 * Startup validation (M6/M93): misconfiguration fails the server at boot
 * with a clear message instead of silently degrading at request time.
 */
export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  const { validateServerConfig } = await import("@/app/api/_lib/proxy-auth");
  const errors = validateServerConfig();
  if (errors.length) {
    console.error(`AgentShield web refuses to start:\n  - ${errors.join("\n  - ")}`);
    // A thrown error only logs "Failed to prepare server" and leaves the
    // process hanging; exit so supervisors see the failure.
    process.exit(1);
  }
}
