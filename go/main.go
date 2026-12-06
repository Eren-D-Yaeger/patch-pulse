package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

type Finding struct {
	RuleID     string `json:"rule_id"`
	Severity   string `json:"severity"`
	Line       int    `json:"line"`
	Snippet    string `json:"snippet"`
	Reason     string `json:"reason"`
	MinimalFix string `json:"minimal_fix"`
}

type ScanReport struct {
	AddedLines int       `json:"added_lines"`
	RiskScore  int       `json:"risk_score"`
	Verdict    string    `json:"verdict"` // PASS | WARN | BLOCK
	Findings   []Finding `json:"findings"`
}

type rule struct {
	id       string
	severity string
	weight   int
	re       *regexp.Regexp
	reason   string
	fix      string
}

var rules = []rule{
	{
		id: "SQLI_STRING_CONCAT", severity: "CRITICAL", weight: 45,
		re:     regexp.MustCompile(`(?i)(execute|query)\s*\(.*(\+|f["']|format\().*(SELECT|INSERT|UPDATE|DELETE)`),
		reason: "Raw string interpolation inside SQL execution opens SQL injection.",
		fix:    "Use parameterized placeholders (e.g., cursor.execute('SELECT ... WHERE id = ?', (user_id,))).",
	},
	{
		id: "DYNAMIC_EVAL_EXEC", severity: "CRITICAL", weight: 40,
		re:     regexp.MustCompile(`\b(eval|exec)\s*\(`),
		reason: "Dynamic code execution on untrusted input enables arbitrary RCE.",
		fix:    "Replace with ast.literal_eval() or an explicit dispatch table.",
	},
	{
		id: "HARDCODED_SECRET", severity: "HIGH", weight: 35,
		re:     regexp.MustCompile(`(?i)(api_key|secret_key|password|token)\s*=\s*["'][A-Za-z0-9_\-]{12,}["']`),
		reason: "Hardcoded credential detected in added diff line.",
		fix:    "Load from environment variable (os.environ['API_KEY']) instead of source code.",
	},
	{
		id: "BARE_EXCEPT_SWALLOW", severity: "MEDIUM", weight: 18,
		re:     regexp.MustCompile(`^\s*except\s*:\s*(pass)?\s*$`),
		reason: "Bare except silently swallows runtime failures and hides Vibe-Coding bugs.",
		fix:    "Catch specific exception classes and log or re-raise with context.",
	},
	{
		id: "MISSING_HTTP_TIMEOUT", severity: "MEDIUM", weight: 15,
		re:     regexp.MustCompile(`requests\.(get|post|put|delete)\([^)]*\)\s*$`),
		reason: "Outbound HTTP call without timeout can hang worker threads indefinitely.",
		fix:    "Pass explicit timeout=10 parameter to requests call.",
	},
	{
		id: "SHELL_INJECTION_TRUE", severity: "CRITICAL", weight: 45,
		re:     regexp.MustCompile(`subprocess\.(run|Popen|call|check_output)\([^)]*shell\s*=\s*True`),
		reason: "Subprocess invocation with shell=True enables OS command injection.",
		fix:    "Pass an explicit argv list with shell=False.",
	},
}

func ScanUnifiedDiff(diff string) ScanReport {
	lines := strings.Split(diff, "\n")
	report := ScanReport{Findings: []Finding{}}
	lineNo := 0

	for _, raw := range lines {
		if strings.HasPrefix(raw, "+++") || strings.HasPrefix(raw, "---") || strings.HasPrefix(raw, "@@") {
			continue
		}
		if strings.HasPrefix(raw, "+") {
			lineNo++
			report.AddedLines++
			code := strings.TrimPrefix(raw, "+")
			trimmed := strings.TrimSpace(code)
			if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
				continue
			}
			for _, r := range rules {
				if r.id == "MISSING_HTTP_TIMEOUT" && strings.Contains(code, "timeout=") {
					continue
				}
				if r.re.MatchString(code) {
					report.RiskScore += r.weight
					report.Findings = append(report.Findings, Finding{
						RuleID:     r.id,
						Severity:   r.severity,
						Line:       lineNo,
						Snippet:    strings.TrimSpace(code),
						Reason:     r.reason,
						MinimalFix: r.fix,
					})
				}
			}
		}
	}

	if report.RiskScore >= 40 {
		report.Verdict = "BLOCK"
	} else if report.RiskScore >= 15 {
		report.Verdict = "WARN"
	} else {
		report.Verdict = "PASS"
	}
	return report
}

func main() {
	sample := "+def get_user(cur, uid):\n+    return cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n+    r = requests.get('https://api.example.com/v1')\n"
	rep := ScanUnifiedDiff(sample)
	out, _ := json.Marshal(rep)
	fmt.Println(string(out))
}
