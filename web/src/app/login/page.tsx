import type { Metadata } from "next";
import { LoginForm } from "./login-form";

export const metadata: Metadata = { title: "Sign in" };

export default function LoginPage() {
  return (
    <main className="login-page">
      <section className="login-card" aria-labelledby="login-title">
        <h1 id="login-title">Sign in to the AgentShield console</h1>
        <p>
          The console reads the live audit trail, so it needs a session. Use the
          operator password for read-only access or the admin password to decide
          approvals and change settings.
        </p>
        <LoginForm />
      </section>
    </main>
  );
}
