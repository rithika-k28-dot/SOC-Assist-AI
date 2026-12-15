"""Benchmark Ollama models on a real stored investigation to pick the best fit for this machine.

Replays the latest completed investigation's evidence through the same LLM step the pipeline
uses (structured JSON + Pydantic validation) and reports time, validity and citation quality.

Usage:  python scripts/benchmark_models.py llama3.2:3b qwen2.5:3b llama3.1 [--runs 2]
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.database import SessionLocal  # noqa: E402
from app.models import Case, InvestigationResult  # noqa: E402
from app.services.investigation_analysis import run_llm  # noqa: E402
from app.services.settings_service import get_config  # noqa: E402


def ollama_ps() -> str:
    try:
        out = subprocess.run(["ollama", "ps"], capture_output=True, text=True, timeout=10).stdout
        return " | ".join(line.split("  ")[0] + " " + " ".join(p for p in line.split("  ") if "GPU" in p or "CPU" in p).strip()
                          for line in out.splitlines()[1:] if line.strip())
    except Exception as exc:  # pragma: no cover
        return f"n/a ({exc})"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("models", nargs="+")
    ap.add_argument("--runs", type=int, default=2)
    args = ap.parse_args()

    db = SessionLocal()
    inv = (db.query(InvestigationResult).filter_by(status="completed")
           .order_by(InvestigationResult.completed_at.desc()).first())
    if not inv:
        sys.exit("No completed investigation found – run one first.")
    case = db.get(Case, inv.case_id)
    case_d = {"case_number": case.case_number, "title": case.title}
    correlation = {**inv.correlation,
                   "knowledge": [{"id": f"KB{i + 1}", **r} for i, r in enumerate(inv.rag_references)]}
    valid_ids = {e["id"] for e in correlation["evidence"]}
    base_cfg = get_config(db)
    db.close()
    print(f"Case {case.case_number}: {len(valid_ids)} evidence items, classification "
          f"{inv.auth_analysis.get('classification')}\n")
    print(f"{'model':<16}{'run':>4}{'seconds':>9}  {'valid':<6}{'findings':>9}{'cited ok':>10}  assessment / placement")
    for model in args.models:
        cfg = {**base_cfg, "ollama.model": model, "ollama.fallback_model": "", "ollama.enabled": True}
        for run in range(1, args.runs + 1):
            t0 = time.perf_counter()
            try:
                out, _ = run_llm(cfg, case_d, inv.auth_analysis, inv.mitre_mappings, correlation)
                dt = time.perf_counter() - t0
                cited = sum(1 for f in out.findings if f.evidence_ids and set(f.evidence_ids) <= valid_ids)
                print(f"{model:<16}{run:>4}{dt:>9.1f}  {'yes':<6}{len(out.findings):>9}{cited:>7}/{len(out.findings):<2}  "
                      f"{out.assessment} / {ollama_ps()}")
            except Exception as exc:
                print(f"{model:<16}{run:>4}{time.perf_counter() - t0:>9.1f}  {'NO':<6}  {str(exc)[:110]}")
        subprocess.run(["ollama", "stop", model], capture_output=True)


if __name__ == "__main__":
    main()
