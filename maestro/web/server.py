"""Threaded HTTP API + Static Web UI server for MAESTRO (no external frameworks required)."""
from collections import Counter
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from maestro.config import DEFAULT_DB_PATH, DEFAULT_SCHEMA_PATH, LOGS_DIR, OUTPUT_DIR
from maestro.ingestion.injector import inject_logs
from maestro.ingestion.ocsf_validator import HTTPActivityValidator
from maestro.ingestion.pipeline import consume
from maestro.ingestion.sources import get_source_adapter
from maestro.llm.providers import LLMClient
from maestro.memory.store import IncidentMemoryStore
from maestro.runner import analyze_cases, apply_analyst_decision

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _json_safe_case(case: dict) -> dict:
    for item in case.get("slm_findings", []):
        item["evidence_refs"] = json.loads(item.pop("evidence_refs_json", "[]") or "[]")
        item["raw_output"] = json.loads(item.pop("raw_output_json", "{}") or "{}")
    for item in case.get("decisions", []):
        item["evidence_refs"] = json.loads(item.pop("evidence_refs_json", "[]") or "[]")
        item["rag_refs"] = json.loads(item.pop("rag_refs_json", "[]") or "[]")
        item["retrieval_gaps"] = json.loads(item.pop("retrieval_gaps_json", "[]") or "[]")
    for item in case.get("policy_checks", []):
        item["reasons"] = json.loads(item.pop("reasons_json", "[]") or "[]")
        raw_rev = item.pop("revised_action_json", None)
        item["revised_action"] = json.loads(raw_rev) if raw_rev else None
    return case


def _build_overview(db_path: Path) -> dict:
    llm = LLMClient()
    with IncidentMemoryStore(db_path) as store:
        runs = [dict(r) for r in store.conn.execute("SELECT * FROM runs ORDER BY started_at DESC").fetchall()]
        for r in runs:
            r["counts"] = json.loads(r.pop("counts_json") or "{}")

        total_events = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        valid_events = store.conn.execute("SELECT COUNT(*) FROM events WHERE outcome='valid'").fetchone()[0]
        total_cases = store.conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
        analyzed_cases = store.conn.execute("SELECT COUNT(DISTINCT case_id) FROM slm_findings").fetchone()[0]

        sev_rows = store.conn.execute("SELECT severity, COUNT(*) AS c FROM cases GROUP BY severity").fetchall()
        status_rows = store.conn.execute("SELECT status, COUNT(*) AS c FROM cases GROUP BY status").fetchall()
        verdict_rows = store.conn.execute("SELECT verdict, COUNT(*) AS c FROM policy_checks GROUP BY verdict").fetchall()
        action_rows = store.conn.execute("SELECT action_type, COUNT(*) AS c FROM soar_actions GROUP BY action_type").fetchall()
        latency_rows = store.conn.execute(
            "SELECT agent_name, AVG(latency_ms) AS avg_ms, COUNT(*) AS n FROM slm_findings GROUP BY agent_name"
        ).fetchall()
        active_enf = store.conn.execute(
            "SELECT COUNT(*) FROM enforcement_state WHERE status = 'active'"
        ).fetchone()[0]

    return {
        "llm_provider": llm.provider,
        "llm_model": llm.model,
        "runs": runs,
        "totals": {
            "events": total_events,
            "valid_events": valid_events,
            "cases": total_cases,
            "analyzed_cases": analyzed_cases,
            "active_enforcements": active_enf,
        },
        "severity_counts": {r["severity"]: r["c"] for r in sev_rows},
        "case_status_counts": {r["status"]: r["c"] for r in status_rows},
        "policy_verdicts": {r["verdict"]: r["c"] for r in verdict_rows},
        "soar_action_counts": {r["action_type"]: r["c"] for r in action_rows},
        "slm_avg_latency_ms": {r["agent_name"]: round(r["avg_ms"] or 0.0, 2) for r in latency_rows},
        "available_logs": sorted(p.name for p in LOGS_DIR.glob("*") if p.is_file()),
    }


def make_handler(db_path: Path):
    class MaestroHandler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

        def log_message(self, format, *args):
            pass  # keep terminal clean

        def _send_json(self, payload: dict, status: int = HTTPStatus.OK):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/overview":
                return self._send_json(_build_overview(db_path))

            if path == "/api/cases":
                status_filter = (qs.get("status") or [""])[0]
                sev_filter = (qs.get("severity") or [""])[0]
                analyzed_only = (qs.get("analyzed") or ["0"])[0] == "1"
                limit = min(int((qs.get("limit") or ["100"])[0]), 500)

                query = "SELECT * FROM cases WHERE 1=1"
                params: list = []
                if analyzed_only:
                    query += " AND case_id IN (SELECT DISTINCT case_id FROM slm_findings)"
                if status_filter:
                    query += " AND status = ?"
                    params.append(status_filter)
                if sev_filter:
                    query += " AND severity = ?"
                    params.append(sev_filter)
                query += " ORDER BY risk_score DESC, event_count DESC LIMIT ?"
                params.append(limit)

                with IncidentMemoryStore(db_path) as store:
                    rows = store.conn.execute(query, params).fetchall()
                    items = []
                    for r in rows:
                        d = dict(r)
                        d["is_internal"] = bool(d["is_internal"])
                        d["signals"] = json.loads(d.pop("signals_json") or "[]")
                        d.pop("features_json", None)
                        dec = store.conn.execute(
                            "SELECT proposed_action, confidence FROM orchestrator_decisions WHERE case_id = ? ORDER BY id DESC LIMIT 1",
                            (d["case_id"],),
                        ).fetchone()
                        d["proposed_action"] = dec["proposed_action"] if dec else None
                        d["confidence"] = dec["confidence"] if dec else None
                        pol = store.conn.execute(
                            "SELECT verdict FROM policy_checks WHERE case_id = ? ORDER BY id DESC LIMIT 1",
                            (d["case_id"],),
                        ).fetchone()
                        d["policy_verdict"] = pol["verdict"] if pol else None
                        items.append(d)
                return self._send_json({"cases": items})

            if path.startswith("/api/cases/"):
                case_id = path.removeprefix("/api/cases/")
                with IncidentMemoryStore(db_path) as store:
                    case = store.get_case_context(case_id)
                if not case:
                    return self._send_json({"error": "Case not found"}, status=HTTPStatus.NOT_FOUND)
                return self._send_json(_json_safe_case(case))

            if path == "/api/enforcement":
                with IncidentMemoryStore(db_path) as store:
                    active = [
                        dict(r)
                        for r in store.conn.execute(
                            "SELECT * FROM enforcement_state ORDER BY updated_at DESC"
                        ).fetchall()
                    ]
                    audit = [
                        dict(r)
                        for r in store.conn.execute(
                            "SELECT * FROM soar_actions ORDER BY id DESC LIMIT 200"
                        ).fetchall()
                    ]
                return self._send_json({"enforcement_state": active, "audit_log": audit})

            if path == "/":
                self.path = "/index.html"
            return super().do_GET()

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json()
            except Exception as err:
                return self._send_json({"error": f"Invalid JSON: {err}"}, status=HTTPStatus.BAD_REQUEST)

            if path == "/api/analyze":
                res = analyze_cases(
                    db_path=db_path,
                    run_id=body.get("run_id") or None,
                    min_risk=float(body.get("min_risk", 40.0)),
                    limit=min(int(body.get("limit", 40)), 200),
                )
                return self._send_json(res)

            if path == "/api/ingest-and-analyze":
                log_name = body.get("log_file") or ""
                raw_text = body.get("raw_logs") or ""
                if raw_text.strip():
                    upload_path = OUTPUT_DIR / "uploaded_scenario.log"
                    upload_path.write_text(raw_text, encoding="utf-8")
                    target_path = upload_path
                elif log_name and (LOGS_DIR / log_name).resolve().parent == LOGS_DIR.resolve():
                    target_path = LOGS_DIR / log_name
                else:
                    return self._send_json({"error": "Provide a valid log_file or raw_logs."}, status=HTTPStatus.BAD_REQUEST)

                adapter = get_source_adapter("apache_combined")
                validator = HTTPActivityValidator(DEFAULT_SCHEMA_PATH)
                records = inject_logs(target_path, mode="batch", delay_seconds=0.0, max_lines=None)
                consume(
                    records=records,
                    validator=validator,
                    adapter=adapter,
                    output_dir=OUTPUT_DIR,
                    db_path=db_path,
                    source_path=target_path,
                    save_jsonl=False,
                    correlate=True,
                )
                res = analyze_cases(
                    db_path=db_path,
                    run_id=None,
                    min_risk=float(body.get("min_risk", 25.0)),
                    limit=min(int(body.get("limit", 40)), 200),
                )
                return self._send_json(res)

            if path.startswith("/api/cases/") and path.endswith("/decision"):
                case_id = path.removeprefix("/api/cases/").removesuffix("/decision")
                res = apply_analyst_decision(
                    db_path=db_path,
                    case_id=case_id,
                    analyst_action=body.get("analyst_action", "approve"),
                    modified_action=body.get("modified_action"),
                    modified_target_type=body.get("modified_target_type"),
                    modified_target_value=body.get("modified_target_value"),
                    notes=body.get("notes", ""),
                )
                status = HTTPStatus.BAD_REQUEST if "error" in res else HTTPStatus.OK
                return self._send_json(res, status=status)

            if path == "/api/enforcement/revoke":
                et = body.get("entity_type")
                ev = body.get("entity_value")
                at = body.get("action_type")
                with IncidentMemoryStore(db_path) as store:
                    store.conn.execute(
                        "UPDATE enforcement_state SET status = 'revoked' WHERE entity_type=? AND entity_value=? AND action_type=?",
                        (et, ev, at),
                    )
                    store.commit()
                return self._send_json({"status": "revoked"})

            return self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    return MaestroHandler


def run_server(host: str = "127.0.0.1", port: int = 8000, db_path: Path = DEFAULT_DB_PATH) -> None:
    server = ThreadingHTTPServer((host, port), make_handler(Path(db_path)))
    print(f"MAESTRO SOC Dashboard running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down MAESTRO web server.")
    finally:
        server.server_close()
