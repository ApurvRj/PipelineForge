"""Standalone CLI evaluation runner for PipelineForge (18 labelled synthetic cases).

Usage:
    python eval/run_eval.py
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.analyzers.scanner import analyze_repository_detailed  # noqa: E402
from app.engine import synthesize_and_gate  # noqa: E402
from app.models import RunOptions, Target  # noqa: E402


def main() -> int:
    cases_path = ROOT / "eval" / "cases.jsonl"
    cases = [
        json.loads(line)
        for line in cases_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    detection_hits = valid_hits = stage_hits = gate_hits = secrets_found = 0
    total_ms = 0.0
    rows: list[str] = []
    failures = 0

    for case in cases:
        expected = case["expected"]
        target = Target(case.get("target", "github_actions"))
        options = RunOptions(**case.get("options", {}))
        started = time.perf_counter()

        with tempfile.TemporaryDirectory(prefix="pf-eval-") as tmp:
            root = Path(tmp).resolve()
            for rel, content in case.get("files", {}).items():
                dest = (root / rel).resolve()
                dest.relative_to(root)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
            analysis = analyze_repository_detailed(root)

        outcome = synthesize_and_gate(analysis, target, options)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        total_ms += elapsed_ms

        d = analysis.detected
        det_ok = (
            d.language == expected["language"]
            and d.build_tool == expected["build_tool"]
            and d.test_framework == expected["test_framework"]
            and d.dockerfile == expected["dockerfile"]
        )
        valid_ok = outcome.validation.valid == expected["schema_valid"]
        stages_ok = outcome.stages == expected["stages"]
        gate_ok = outcome.needs_human_review == expected["needs_human_review"]
        secrets = len(outcome.validation.secret_findings)

        detection_hits += int(det_ok)
        valid_hits += int(valid_ok)
        stage_hits += int(stages_ok)
        gate_hits += int(gate_ok)
        secrets_found += secrets

        ok = det_ok and valid_ok and stages_ok and gate_ok and secrets == 0
        if not ok:
            failures += 1
        rows.append(
            f"[{'PASS' if ok else 'FAIL'}] {case['id']:<28} "
            f"engine={outcome.validation.validator_engine:<15} "
            f"review={str(outcome.needs_human_review):<5} conf={outcome.confidence:.2f} "
            f"({elapsed_ms:.2f} ms)"
        )

    n = len(cases)
    print(f"PipelineForge Offline Evaluation (synthetic dataset, labelled by author, {n} cases)")
    print("-" * 82)
    print(f"Passed:             {n - failures} / {n}")
    print(f"Detection accuracy: {detection_hits} / {n} ({detection_hits / n * 100:.1f}%)")
    print(f"Valid on 1st pass:  {valid_hits} / {n} ({valid_hits / n * 100:.1f}%)")
    print(f"Required stages:    {stage_hits} / {n} ({stage_hits / n * 100:.1f}%)")
    print(f"Gate accuracy:      {gate_hits} / {n} ({gate_hits / n * 100:.1f}%)")
    print(f"Hard-coded secrets: {secrets_found} (target 0)")
    print(f"Avg. runtime:       {total_ms / n:.2f} ms")
    print("Green runs on fork: NOT YET RUN (requires live GitHub fork + Actions token)")
    print("-" * 82)
    print("\n".join(rows))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
