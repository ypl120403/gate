# Gate Release Evidence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans inline. Steps use checkbox syntax.

**Goal:** Take the latest archive forward without losing the cold-start fix, and make the isolated candidate safe to evaluate against 1.2.7.

**Architecture:** Keep the validated descendant of the supplied archive; leave main and current subscriptions untouched. Keep ledger-derived diagnostics separate from real account and client measurements.

**Tech Stack:** Python 3.11, pytest, GitHub Actions and existing Cloudflare infrastructure.

**Spec:** Approved Gate acceptance requirements, 2026-12-16; release gates in ROUND5_STATUS.md.

- [ ] Verify archive identity and match patched branch; run fixture-only regressions.
- [ ] Make read-only cloud and local displays agree on the timed hold, expiry and unknown input. Test stale, malformed, and inconsistent snapshots; the report must never authorize requests.
- [ ] Exercise recovery in fixtures before proposing any manual action. Never publish synthetic output.
- [ ] Stage controlled A/B against 1.2.7 after read-only budget recheck; record real client, cost, exit and uptime data independently. User must confirm any production cutover separately.
