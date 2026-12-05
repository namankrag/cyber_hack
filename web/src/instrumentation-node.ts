import { validateServerConfig } from "@/app/api/_lib/proxy-auth";

const errors = validateServerConfig();
if (errors.length) {
  console.error(`AgentShield web refuses to start:\n  - ${errors.join("\n  - ")}`);
  // A thrown error only logs "Failed to prepare server" and leaves the
  // process hanging; exit so supervisors see the failure.
  process.exit(1);
}
