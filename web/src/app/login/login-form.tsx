"use client";

import { useState } from "react";
import { adminLogin } from "@/lib/api/client";
import { toApiFailure } from "@/lib/api/errors";

function safeNext(): string {
  if (typeof window === "undefined") return "/workspace";
  const next = new URLSearchParams(window.location.search).get("next") || "/workspace";
  // Only same-site relative paths: never an open redirect.
  return next.startsWith("/") && !next.startsWith("//") ? next : "/workspace";
}

export function LoginForm() {
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      await adminLogin(password);
      window.location.assign(safeNext());
    } catch (err) {
      const failure = toApiFailure(err);
      setError(
        failure.status === 401
          ? "That password is not valid."
          : (failure.message ?? "Sign-in failed."),
      );
      setBusy(false);
    }
  };

  return (
    <form className="login-form" onSubmit={submit}>
      <label htmlFor="login-password">Password</label>
      <input
        id="login-password"
        type="password"
        autoComplete="current-password"
        value={password}
        onChange={(event) => setPassword(event.target.value)}
        required
      />
      {error ? (
        <p className="login-error" role="alert">
          {error}
        </p>
      ) : null}
      <button type="submit" disabled={busy || !password}>
        {busy ? "Signing in…" : "Sign in"}
      </button>
    </form>
  );
}
