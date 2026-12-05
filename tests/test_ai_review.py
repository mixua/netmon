import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / ".github" / "scripts"))
import ai_review as a  # noqa: E402

BAD = {"verdict": "fail", "summary": "s", "findings": [{"severity": "high", "file": "x.py", "line": 1}]}
OK = {"verdict": "pass", "summary": "ok", "findings": []}


def run(monkeypatch, tmp_path, confirm_keeps: bool) -> int:
    def fake(role, model, user):
        a.spent += 0.01
        r = BAD if role == "security" or (role == "confirm" and confirm_keeps) else OK
        return {**r, "model": model}

    monkeypatch.setattr(a, "ask", fake)
    monkeypatch.setattr(a, "spent", 0.0)
    monkeypatch.setenv("OPENROUTER_API_KEY", "x")
    monkeypatch.setattr(sys, "argv", ["x", "HEAD~1", "HEAD"])
    root = Path(__file__).parents[1]
    monkeypatch.setattr(a, "git", lambda *args: "diff --git a/x b/x\n+1\n")
    monkeypatch.chdir(tmp_path)
    for d in a.CONTEXT_DOCS:
        (tmp_path / d).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / d).write_text((root / d).read_text())
    return a.main()


def test_blocker_needs_confirmation(monkeypatch, tmp_path):
    assert run(monkeypatch, tmp_path, confirm_keeps=False) == 0
    assert run(monkeypatch, tmp_path, confirm_keeps=True) == 1
    assert "Блокує CI: так" in (tmp_path / "review.md").read_text()
