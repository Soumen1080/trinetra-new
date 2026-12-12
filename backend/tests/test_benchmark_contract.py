"""A labelled miss or negative detection must fail the matching language group."""
from pathlib import Path


def test_benchmark_detects_seeded_regressions(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    import benchmark_accuracy as benchmark

    def fake_scan(root):
        if root.name == "negative":
            return [{"path": str(root / "examples.js"), "start": {"line": 2}, "check_id": "unexpected"}]
        return []

    monkeypatch.setattr(benchmark, "run_semgrep", fake_scan)
    report = benchmark.benchmark()
    groups = report.to_dict()["source_by_language"]
    assert not report.passed
    assert groups["JavaScript"]["fp"] == 1
    assert groups["Python"]["fp"] == 0
    assert groups["Python"]["fn"] == 13
    assert groups["TypeScript"]["fn"] == 1
    assert len(report.false_negatives) == len(benchmark.EXPECTED)
