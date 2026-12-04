# PatchPulse

Fast **Go 1.22 + Python FastAPI + TypeScript** AI-Patch Security & Reliability Gate built specifically for **TechArenaX Vibe Coding Challenge S01** (14 participants).

## What It Catches Before You Merge Vibe-Coded PRs
- `SQLI_STRING_CONCAT` (CRITICAL): f-string / `+` interpolation in SQL queries
- `DYNAMIC_EVAL_EXEC` (CRITICAL): `eval()` / `exec()` RCE vectors
- `HARDCODED_SECRET` (HIGH): Committed API keys / tokens
- `BARE_EXCEPT_SWALLOW` (MEDIUM): Silent `except: pass` error masking
- `MISSING_HTTP_TIMEOUT` (MEDIUM): Unbounded `requests.get()` worker hangs

## Quick Verification
```bash
cd go && go test -v ./... && go run .
uvicorn api.main:app --port 8044
```
