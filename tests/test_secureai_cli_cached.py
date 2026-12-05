"""M54: `secureai eval --cached` is instant, labelled as cached, and honest."""
import json

from secureai.cli import main


def test_eval_cached_shows_saved_scorecard_with_age(tmp_path, capsys):
    gates = {"g1": {"passed": True, "actual": "5/5", "target": "100%"}}
    (tmp_path / "scorecard.json").write_text(json.dumps({
        "generated_at": "2026-01-02T03:04:05+00:00",
        "grading": {"passed": True, "gates": gates}}), encoding="utf-8")
    assert main(["eval", "--cached", "--out-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "CACHED result from 2026-01-02" in out and "not a fresh run" in out
    assert "1/1 gates (cached)" in out


def test_eval_cached_fails_loudly_without_a_scorecard(tmp_path, capsys):
    assert main(["eval", "--cached", "--out-dir", str(tmp_path)]) == 1
    assert "No usable cached scorecard" in capsys.readouterr().out
