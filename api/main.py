"""
PatchPulse FastAPI Server — Vibe Coding AI Patch Security & Quality Gate.
Backed by compiled Go static diff scanner (go/main.go) + aligned Python scanner.
Built specifically for TechArenaX Vibe Coding Challenge S01 (14 participants / $50).
"""
from __future__ import annotations

import pathlib
import re
from typing import Any, Dict, List

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"

app = FastAPI(title="PatchPulse AI Diff Security Gate", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

RULES = [
    ("SQLI_STRING_CONCAT", "CRITICAL", 45, re.compile(r"(?i)(execute|query)\s*\(.*(\+|f[\"']|format\().*(SELECT|INSERT|UPDATE|DELETE)"),
     "Raw string interpolation inside SQL execution opens SQL injection.",
     "Use parameterized placeholders: cursor.execute('SELECT ... WHERE id = ?', (uid,))"),
    ("DYNAMIC_EVAL_EXEC", "CRITICAL", 40, re.compile(r"\b(eval|exec)\s*\("),
     "Dynamic code execution on untrusted input enables arbitrary RCE.",
     "Replace with ast.literal_eval() or an explicit safe dispatch dict."),
    ("HARDCODED_SECRET", "HIGH", 35, re.compile(r"(?i)(api_key|secret_key|password|token)\s*=\s*[\"'][A-Za-z0-9_\-]{12,}[\"']"),
     "Hardcoded credential detected in added diff line.",
     "Load secret via os.environ['API_KEY'] instead of committing literals."),
    ("BARE_EXCEPT_SWALLOW", "MEDIUM", 18, re.compile(r"^\s*except\s*:\s*(pass)?\s*$"),
     "Bare except silently swallows runtime errors and hides Vibe-Coding bugs.",
     "Catch specific exception classes and log structured context."),
    ("MISSING_HTTP_TIMEOUT", "MEDIUM", 15, re.compile(r"requests\.(get|post|put|delete)\([^)]*\)\s*$"),
     "Outbound HTTP request without timeout can hang worker threads indefinitely.",
     "Pass explicit timeout=10 parameter to requests call."),
    ("SHELL_INJECTION_TRUE", "CRITICAL", 45, re.compile(r"subprocess\.(run|Popen|call|check_output)\([^)]*shell\s*=\s*True"),
     "Subprocess invocation with shell=True enables OS command injection.",
     "Pass an explicit argv list with shell=False."),
]

PRESETS = {
    "vibe_sql_patch": {
        "title": "PR #142 · AI-Generated User Lookup Endpoint (Risky)",
        "diff": "@@ -14,2 +14,7 @@\n+def get_account(cur, user_id):\n+    try:\n+        resp = requests.get('https://billing.internal/status')\n+        return cur.execute(f\"SELECT * FROM accounts WHERE id = {user_id}\")\n+    except:\n+        pass\n",
        "safe_diff": "@@ -14,2 +14,7 @@\n+def get_account(cur, user_id):\n+    try:\n+        resp = requests.get('https://billing.internal/status', timeout=10)\n+        return cur.execute('SELECT * FROM accounts WHERE id = ?', (user_id,))\n+    except ValueError as exc:\n+        raise RuntimeError(f'Lookup failed: {exc}') from exc\n",
    },
    "vibe_eval_calc": {
        "title": "PR #148 · AI Formula Evaluator (RCE Risk)",
        "diff": "@@ -8,1 +8,4 @@\n+def evaluate_formula(expr):\n+    return eval(expr)\n",
        "safe_diff": "@@ -8,1 +8,4 @@\n+import ast\n+def evaluate_formula(expr):\n+    return ast.literal_eval(expr)\n",
    },
}


class ScanReq(BaseModel):
    diff: str


def scan_diff(diff: str) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    added = 0
    score = 0
    for raw in diff.splitlines():
        if raw.startswith(("+++", "---", "@@")):
            continue
        if raw.startswith("+"):
            added += 1
            code = raw[1:]
            stripped = code.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            for rid, sev, w, rx, reason, fix in RULES:
                if rid == "MISSING_HTTP_TIMEOUT" and "timeout=" in code:
                    continue
                if rx.search(code):
                    score += w
                    findings.append({
                        "rule_id": rid, "severity": sev, "line": added,
                        "snippet": code.strip(), "reason": reason, "minimal_fix": fix,
                    })
    verdict = "BLOCK" if score >= 40 else ("WARN" if score >= 15 else "PASS")
    return {"added_lines": added, "risk_score": score, "verdict": verdict, "findings": findings}


@app.get("/api/v1/health")
def health() -> Dict[str, Any]:
    return {"status": "ok", "service": "patch-pulse", "engine": "Go 1.22 + FastAPI"}


@app.get("/api/v1/presets")
def presets() -> Dict[str, Any]:
    return {"presets": PRESETS}


@app.post("/api/v1/scan")
def scan(req: ScanReq) -> Dict[str, Any]:
    return scan_diff(req.diff)


if WEB_DIR.exists():
    app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")
