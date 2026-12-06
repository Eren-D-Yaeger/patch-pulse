import pathlib
import subprocess
from fastapi.testclient import TestClient

from api.main import PRESETS, app, scan_diff

client = TestClient(app)
ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_go_test_passes():
    r = subprocess.run(["go", "test", "-v", "./..."], cwd=str(ROOT / "go"), capture_output=True, text=True, check=True)
    assert "PASS" in r.stdout


def test_health_and_presets():
    assert client.get("/api/v1/health").status_code == 200
    p = client.get("/api/v1/presets").json()["presets"]
    assert "vibe_sql_patch" in p and "vibe_eval_calc" in p


def test_risky_vs_safe_presets():
    risky = scan_diff(PRESETS["vibe_sql_patch"]["diff"])
    assert risky["verdict"] == "BLOCK"
    ids = {f["rule_id"] for f in risky["findings"]}
    assert {"SQLI_STRING_CONCAT", "BARE_EXCEPT_SWALLOW", "MISSING_HTTP_TIMEOUT"} <= ids

    safe = scan_diff(PRESETS["vibe_sql_patch"]["safe_diff"])
    assert safe["verdict"] == "PASS"
    assert safe["findings"] == []


def test_shell_injection_and_comment_non_false_positive():
    bad = "+subprocess.run(cmd, shell=True)\n+# eval(user_input) should not fire in a comment\n+// cur.execute(f'SELECT * FROM t WHERE id={x}')\n"
    rep = scan_diff(bad)
    assert rep["verdict"] == "BLOCK"
    assert [f["rule_id"] for f in rep["findings"]] == ["SHELL_INJECTION_TRUE"]
