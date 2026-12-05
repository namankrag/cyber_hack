# SecureAI — 2-minute demo (formerly "90-second")

**Honest timing (M96).** Measured 2026-12-05 on a 4 vCPU Linux box, Python
3.11.18, nothing else running: `platform` 7.3 s, `loop` 11.7 s,
`eval --once` 30.9 s, so about 50 s of commands plus talking: budget
**2 minutes**, not 90 seconds. On a slower or busy machine an earlier audit
measured up to ~8 minutes for the same three commands. Every long step
prints a heartbeat with elapsed time. If time is short, use
`secureai eval --cached` (instant): it shows the last saved scorecard and
says **CACHED** with its age, so never present it as a fresh run.

All steps use the bundled synthetic fixtures. No API keys or external services
are needed for the core demo. If the `secureai` console script is not installed, prefix every command below with `python -m` (e.g. `python -m secureai platform ...`) - no install needed.

## 0:00–0:25 — runtime enforcement and bridge

Run:

```bash
secureai platform --engine ast --report reports/platform_dashboard.html
```

Show the unified dashboard or console output. Point out the allowed public
search, blocked injected customer-data call, and legitimate email held for
approval. The blocked call automatically opens a linked code scan for the
governed tool implementation. (`--engine` defaults to `auto` - the AST scanner when Semgrep is unavailable; `ast` is pinned here for determinism.)

## 0:25–0:55 — closed remediation loop

Run:

```bash
secureai loop --max-iters 8 --report reports/loop_report.json
```

Show the confirmed-finding count falling from five to zero. Each iteration
applies one minimal patch to an isolated VulnBank copy, verifies that exploit
is blocked and regressions remain green, re-attacks the deployed copy, and
rescans it. An unverified patch stops for human review.

## 0:55–1:40 — evaluation gates

Run:

```bash
secureai eval --once --out-dir reports
```

Show the `9/9 gates` result and the generated `reports/scorecard.html`. The
scorecard includes per-scenario decisions and reasons, code locations and
patch evidence, regression outcomes, and the loop trend. The independent
grader rechecks the code findings and the reconstructed final loop copy.

## 1:40–2:00 — close

Highlight the scorecard (2026-12-05 run): five of five planted VulnBank CWEs
found, exploit-confirmed and fixed, plus 3 of 3 on ShopAPI; 70 of 70
regression checks pass; the loop converges in five
iterations with zero residual confirmed vulnerabilities. Benign false
positives are zero in this synthetic set, and the legitimate high-impact
email is held for approval.

Finish by noting the scope: the demo proves the configured behavior against
the bundled practice app and labeled synthetic scenarios. It does not claim
that a heuristic detector catches every real-world prompt injection.
