"""CLI entry point to run MAESTRO analysis (4 SLMs -> RAG -> Orchestrator -> Policy -> SOAR)."""
import argparse
import json
from pathlib import Path

from maestro.config import DEFAULT_DB_PATH
from maestro.runner import analyze_cases

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze correlated cases with MAESTRO agents")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--min-risk", type=float, default=40.0)
    parser.add_argument("--limit", type=int, default=40)
    args = parser.parse_args()
    result = analyze_cases(
        db_path=args.db,
        run_id=args.run_id,
        min_risk=args.min_risk,
        limit=args.limit,
    )
    print(json.dumps(result, indent=2))
