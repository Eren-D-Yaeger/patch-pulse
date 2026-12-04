interface Finding { rule_id: string; severity: string; line: number; snippet: string; reason: string; minimal_fix: string; }
interface ScanRes { added_lines: number; risk_score: number; verdict: string; findings: Finding[]; }

const PRESETS: Record<string, { diff: string; safe: string }> = {
  vibe_sql_patch: {
    diff: "@@ -14,2 +14,7 @@\n+def get_account(cur, user_id):\n+    try:\n+        resp = requests.get('https://billing.internal/status')\n+        return cur.execute(f\"SELECT * FROM accounts WHERE id = {user_id}\")\n+    except:\n+        pass",
    safe: "@@ -14,2 +14,7 @@\n+def get_account(cur, user_id):\n+    try:\n+        resp = requests.get('https://billing.internal/status', timeout=10)\n+        return cur.execute('SELECT * FROM accounts WHERE id = ?', (user_id,))\n+    except ValueError as exc:\n+        raise RuntimeError(f'Lookup failed: {exc}') from exc",
  },
  vibe_eval_calc: {
    diff: "@@ -8,1 +8,4 @@\n+def evaluate_formula(expr):\n+    return eval(expr)",
    safe: "@@ -8,1 +8,4 @@\n+import ast\n+def evaluate_formula(expr):\n+    return ast.literal_eval(expr)",
  },
};

let currentPreset = "vibe_sql_patch";

function localScan(diff: string): ScanRes {
  const rules: Array<[string, string, number, RegExp, string, string]> = [
    ["SQLI_STRING_CONCAT", "CRITICAL", 45, /(execute|query)\s*\(.*(\+|f["']|format\().*(SELECT|INSERT|UPDATE|DELETE)/i,
     "Raw string interpolation inside SQL opens SQL injection.", "Use parameterized placeholders: cursor.execute('... ?', (uid,))"],
    ["DYNAMIC_EVAL_EXEC", "CRITICAL", 40, /\b(eval|exec)\s*\(/,
     "Dynamic eval/exec enables arbitrary code execution.", "Replace with ast.literal_eval()."],
    ["BARE_EXCEPT_SWALLOW", "MEDIUM", 18, /^\s*except\s*:\s*(pass)?\s*$/,
     "Bare except silently hides runtime Vibe-Coding bugs.", "Catch specific exceptions and log context."],
    ["MISSING_HTTP_TIMEOUT", "MEDIUM", 15, /requests\.(get|post|put|delete)\([^)]*\)\s*$/,
     "Outbound HTTP request without timeout can hang workers.", "Pass explicit timeout=10."],
  ];
  const findings: Finding[] = [];
  let added = 0, score = 0;
  for (const raw of diff.split("\n")) {
    if (raw.startsWith("+++") || raw.startsWith("---") || raw.startsWith("@@")) continue;
    if (raw.startsWith("+")) {
      added++;
      const code = raw.slice(1);
      for (const [id, sev, w, rx, reason, fix] of rules) {
        if (id === "MISSING_HTTP_TIMEOUT" && code.includes("timeout=")) continue;
        if (rx.test(code)) {
          score += w;
          findings.push({ rule_id: id, severity: sev, line: added, snippet: code.trim(), reason, minimal_fix: fix });
        }
      }
    }
  }
  return { added_lines: added, risk_score: score, verdict: score >= 40 ? "BLOCK" : score >= 15 ? "WARN" : "PASS", findings };
}

async function runScan(): Promise<void> {
  const ta = document.getElementById("diffInput") as HTMLTextAreaElement;
  let res: ScanRes;
  try {
    const r = await fetch("/api/v1/scan", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ diff: ta.value }),
    });
    if (!r.ok) throw new Error();
    res = await r.json();
  } catch {
    res = localScan(ta.value);
  }
  const stamp = document.getElementById("stampBox")!;
  stamp.className = `stamp-box ${res.verdict === "PASS" ? "pass" : ""}`;
  stamp.innerHTML = `<span>VERDICT: ${res.verdict}</span><span>RISK SCORE ${res.risk_score} · ${res.findings.length} FINDINGS</span>`;

  const list = document.getElementById("findingsList")!;
  list.innerHTML = res.findings.length === 0
    ? `<div style="color:#15803d;font-weight:600;padding:12px 0">Zero security or reliability regressions detected in this patch.</div>`
    : res.findings.map((f) => `
      <div class="finding">
        <div><strong>[${f.severity}] ${f.rule_id}</strong> (Line +${f.line})</div>
        <div style="margin:4px 0"><code>${f.snippet}</code></div>
        <div>${f.reason}</div>
        <div style="margin-top:4px;color:#15803d"><strong>Minimal Fix:</strong> ${f.minimal_fix}</div>
      </div>`).join("");
}

window.addEventListener("DOMContentLoaded", () => {
  const ta = document.getElementById("diffInput") as HTMLTextAreaElement;
  ta.value = PRESETS[currentPreset].diff;
  document.querySelectorAll<HTMLButtonElement>("[data-p]").forEach((btn) => {
    btn.addEventListener("click", () => {
      currentPreset = btn.dataset.p!;
      document.querySelectorAll("[data-p]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      ta.value = PRESETS[currentPreset].diff;
      runScan();
    });
  });
  document.getElementById("applyFixBtn")?.addEventListener("click", () => {
    ta.value = PRESETS[currentPreset].safe;
    runScan();
  });
  ta.addEventListener("input", runScan);
  runScan();
});
