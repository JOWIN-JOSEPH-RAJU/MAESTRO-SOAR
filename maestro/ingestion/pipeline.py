"""End-to-end ingestion -> OCSF normalization -> validation -> correlation -> SQLite."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import traceback
from uuid import uuid4

from maestro.config import (
    DEFAULT_CORRELATION_WINDOW_SECONDS,
    DEFAULT_DB_PATH,
    DEFAULT_DELAY_SECONDS,
    DEFAULT_INJECTION_MODE,
    DEFAULT_LOG_PATH,
    DEFAULT_SCHEMA_PATH,
    OUTPUT_DIR,
)
from maestro.correlation.correlator import correlate_run
from maestro.ingestion.injector import inject_logs
from maestro.ingestion.ocsf_validator import HTTPActivityValidator
from maestro.ingestion.sources import get_source_adapter
from maestro.memory.store import IncidentMemoryStore, utc_now


def process_log(record, validator, adapter, run_id):
    result = {
        "record_id": f"{run_id}:{record.line_number}",
        "run_id": run_id,
        "received_at": utc_now(),
        "source_path": record.source_path,
        "line_number": record.line_number,
        "raw": record.raw,
        "outcome": "parse_failed",
        "stage": "parse",
        "errors": [],
        "anomalies": [],
    }

    # Step 1: Parse.
    try:
        parsed = adapter.parse(record.raw)
        result["parsed"] = parsed

        if not isinstance(parsed, dict):
            result["errors"] = ["Parser returned a non-object result"]
            return result

        result["anomalies"] = list(parsed.get("anomalies") or [])

        # Allow 'complete' AND security-relevant 'partial' records to normalize to OCSF.
        if parsed.get("parse_status") not in {"complete", "partial"}:
            result["errors"] = parsed.get("errors") or ["Parsing failed"]
            return result

    except Exception as error:
        result["errors"] = [f"{type(error).__name__}: {error}"]
        return result

    # Step 2: Map to OCSF.
    result.update(outcome="mapping_failed", stage="mapping")
    try:
        event = adapter.to_ocsf(parsed)
        result["ocsf_event"] = event
    except Exception as error:
        result["errors"] = [f"{type(error).__name__}: {error}"]
        return result

    # Step 3: Validate.
    result.update(outcome="validator_error", stage="validation")
    try:
        validation = validator.validate(event)
        result["validation"] = validation

        if (
            not isinstance(validation, dict)
            or type(validation.get("valid")) is not bool
            or not isinstance(validation.get("errors"), list)
        ):
            result["errors"] = ["Validator returned an unexpected result"]
            return result
    except Exception as error:
        result["errors"] = [f"{type(error).__name__}: {error}"]
        return result

    result["outcome"] = "valid" if validation["valid"] else "invalid"
    result["errors"] = validation["errors"]
    return result


def _event_db_row(result):
    event = result.get("ocsf_event") or {}
    req = event.get("http_request") or {}
    url = req.get("url") or {}
    resp = event.get("http_response") or {}
    src = event.get("src_endpoint") or {}
    unmapped = event.get("unmapped") or {}

    http_method = req.get("http_method") or unmapped.get("http_method") or event.get("activity_name")
    url_path = url.get("path") or unmapped.get("request_target")

    return (
        result["record_id"],
        result["run_id"],
        result["line_number"],
        result["source_path"],
        result["received_at"],
        event.get("time"),
        src.get("ip"),
        http_method,
        url_path,
        resp.get("code"),
        req.get("user_agent"),
        event.get("severity_id", 0),
        result["outcome"],
        json.dumps(result.get("anomalies") or []),
        result["raw"],
        json.dumps(event, ensure_ascii=False) if event else None,
        json.dumps(result.get("errors") or [], ensure_ascii=False),
    )


def consume(
    records,
    validator,
    adapter,
    output_dir,
    db_path=DEFAULT_DB_PATH,
    source_path="",
    window_seconds=DEFAULT_CORRELATION_WINDOW_SECONDS,
    save_jsonl=True,
    correlate=True,
    verbose=False,
    batch_size=1000,
):
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "_" + uuid4().hex
    run_dir = Path(output_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=False)

    counts = dict.fromkeys(
        [
            "lines_read",
            "blank_lines",
            "parse_failed",
            "mapping_failed",
            "validator_error",
            "invalid",
            "valid",
            "partial_normalized",
            "non_standard_method",
        ],
        0,
    )
    status, error_message = "completed", None
    correlation_summary = None

    with IncidentMemoryStore(db_path) as store:
        store.start_run(run_id, str(source_path), adapter.name)
        db_batch = []

        try:
            with ExitStack() as stack:
                files = {}
                if save_jsonl:
                    files = {
                        name: stack.enter_context((run_dir / filename).open("x", encoding="utf-8"))
                        for name, filename in {
                            "valid": "valid_events.jsonl",
                            "invalid": "invalid_events.jsonl",
                            "parse_failed": "parse_failed_events.jsonl",
                        }.items()
                    }

                for record in records:
                    counts["lines_read"] += 1
                    if not record.raw.strip():
                        counts["blank_lines"] += 1
                        continue

                    result = process_log(record, validator, adapter, run_id)
                    outcome = result["outcome"]
                    counts[outcome] += 1

                    parsed_status = (result.get("parsed") or {}).get("parse_status")
                    if outcome == "valid" and parsed_status == "partial":
                        counts["partial_normalized"] += 1
                    if "non_standard_http_method" in (result.get("anomalies") or []):
                        counts["non_standard_method"] += 1

                    if save_jsonl:
                        bucket = outcome if outcome in {"valid", "parse_failed"} else "invalid"
                        serialized = json.dumps(result, ensure_ascii=False, allow_nan=False)
                        files[bucket].write(serialized + "\n")

                    db_batch.append(_event_db_row(result))
                    if len(db_batch) >= batch_size:
                        store.insert_events_batch(db_batch)
                        db_batch.clear()

                    if verbose:
                        print(f"Line {record.line_number}: {outcome}", flush=True)

            if db_batch:
                store.insert_events_batch(db_batch)
                db_batch.clear()

        except KeyboardInterrupt:
            if db_batch:
                store.insert_events_batch(db_batch)
            status, error_message = "interrupted", "Stopped by user"
        except Exception as error:
            if db_batch:
                store.insert_events_batch(db_batch)
            traceback.print_exc()
            status, error_message = "failed", f"{type(error).__name__}: {error}"

        store.finish_run(run_id, status, counts, error_message)

        if status == "completed" and correlate:
            correlation_summary = correlate_run(store, run_id, window_seconds=window_seconds)

    summary = {
        "run_id": run_id,
        "source_path": str(source_path),
        "source_type": adapter.name,
        "status": status,
        "finished_at": utc_now(),
        **counts,
        "saved_counts": {
            "valid": counts["valid"],
            "invalid": counts["invalid"] + counts["mapping_failed"] + counts["validator_error"],
            "parse_failed": counts["parse_failed"],
        },
        "db_path": str(db_path),
        "correlation": correlation_summary,
        "error": error_message,
    }
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"Output folder: {run_dir}")

    failures = sum(
        counts[key]
        for key in ["parse_failed", "mapping_failed", "validator_error", "invalid"]
    )
    return 130 if status == "interrupted" else (1 if status != "completed" or failures else 0)


def main():
    parser = argparse.ArgumentParser(
        description="MAESTRO: Ingest, normalize (OCSF 1.5.0), validate, and correlate security logs"
    )
    parser.add_argument("--source-type", default="apache_combined")
    parser.add_argument("--mode", choices=["stream", "batch"], default=DEFAULT_INJECTION_MODE)
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY_SECONDS)
    parser.add_argument("--input", type=Path, default=DEFAULT_LOG_PATH)
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA_PATH)
    parser.add_argument("--output", type=Path, default=OUTPUT_DIR)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--window-seconds", type=int, default=DEFAULT_CORRELATION_WINDOW_SECONDS)
    parser.add_argument("--max-lines", type=int, default=None)
    parser.add_argument("--all-lines", action="store_true")
    parser.add_argument("--no-jsonl", action="store_true")
    parser.add_argument("--no-correlate", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    try:
        adapter = get_source_adapter(args.source_type)
        validator = HTTPActivityValidator(args.schema)
        max_lines = None if args.all_lines else args.max_lines
        records = inject_logs(
            args.input,
            mode=args.mode,
            delay_seconds=args.delay,
            max_lines=max_lines,
            source_type=args.source_type,
        )
        return consume(
            records=records,
            validator=validator,
            adapter=adapter,
            output_dir=args.output,
            db_path=args.db,
            source_path=args.input,
            window_seconds=args.window_seconds,
            save_jsonl=not args.no_jsonl,
            correlate=not args.no_correlate,
            verbose=args.verbose,
        )
    except Exception as error:
        print(f"Could not run pipeline: {type(error).__name__}: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
