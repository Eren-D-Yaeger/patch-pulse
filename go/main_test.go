package main

import "testing"

func TestBlocksSQLInjectionAndBareExcept(t *testing.T) {
	diff := "+def fetch(cur, uid):\n+    try:\n+        return cur.execute(f\"SELECT * FROM accounts WHERE id={uid}\")\n+    except:\n+        pass\n"
	rep := ScanUnifiedDiff(diff)
	if rep.Verdict != "BLOCK" {
		t.Fatalf("expected BLOCK, got %s", rep.Verdict)
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(rep.Findings))
	}
}

func TestPassesCleanParameterizedPatch(t *testing.T) {
	diff := "+def fetch(cur, uid):\n+    resp = requests.get('https://api.example.com', timeout=10)\n+    return cur.execute('SELECT * FROM accounts WHERE id = ?', (uid,))\n"
	rep := ScanUnifiedDiff(diff)
	if rep.Verdict != "PASS" || len(rep.Findings) != 0 {
		t.Fatalf("expected clean PASS, got %+v", rep)
	}
}

func TestDetectsDynamicEval(t *testing.T) {
	diff := "+val = eval(user_expr)\n"
	rep := ScanUnifiedDiff(diff)
	if rep.Verdict != "BLOCK" || rep.Findings[0].RuleID != "DYNAMIC_EVAL_EXEC" {
		t.Fatalf("expected DYNAMIC_EVAL_EXEC block, got %+v", rep)
	}
}
