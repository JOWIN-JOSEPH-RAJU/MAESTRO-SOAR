"""Correlate normalized OCSF events into entity/time-window incident cases."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import re

from maestro.config import DEFAULT_CORRELATION_WINDOW_SECONDS, SAFE_IPS
from maestro.memory.store import IncidentMemoryStore

SUSPICIOUS_PATH_RE = re.compile(
    r"(wp-admin|wp-login|xmlrpc|\.env|\.git|phpmyadmin|pma|admin/login|"
    r"login\.asp|login\.cgi|login\.php|j_security_check|actuator|boaform|"
    r"hnap1|setup\.cgi|shell|cmd=|/etc/passwd|\.\./|union\+select|select\+|"
    r"eval\(|base64|cgi-bin|config\.json|backup|swagger|console)",
    re.IGNORECASE,
)

SCANNER_UA_RE = re.compile(
    r"(masscan|nmap|nikto|sqlmap|zgrab|gobuster|dirbuster|wpscan|nuclei|"
    r"acunetix|nessus|openvas|censys|shodan|palo alto|expanse|hydra|"
    r"metasploit|burp|fuzz|scanner|ivre-masscan)",
    re.IGNORECASE,
)

SUSPICIOUS_METHODS = frozenset({"PRI", "DEBUG", "TRACE", "CONNECT", "PUT", "DELETE", "PURGE"})


def _ms_to_iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).isoformat()


def _severity_from_score(score: float) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 10:
        return "low"
    return "benign"


def _build_case(run_id: str, src_ip: str, window_idx: int, events: list[dict]) -> dict:
    times = [e["event_time_ms"] for e in events if e["event_time_ms"] is not None]
    start_ms = min(times)
    end_ms = max(times)
    duration_min = max((end_ms - start_ms) / 60_000.0, 1.0)

    methods = Counter()
    statuses = Counter()
    anomalies = Counter()
    paths = set()
    user_agents = set()
    suspicious_paths = Counter()
    scanner_uas = set()
    count_4xx = 0
    count_5xx = 0

    samples = []
    interesting_samples = []

    for e in events:
        method = e.get("http_method") or "UNKNOWN"
        path = e.get("url_path") or ""
        status = e.get("status_code") or 0
        ua = e.get("user_agent") or ""
        ev_anomalies = e.get("anomalies") or []

        methods[method] += 1
        statuses[str(status)] += 1
        if 400 <= status < 500:
            count_4xx += 1
        elif 500 <= status < 600:
            count_5xx += 1

        if path:
            paths.add(path)
        if ua:
            user_agents.add(ua)

        is_interesting = False
        if ev_anomalies:
            is_interesting = True
            for a in ev_anomalies:
                anomalies[a] += 1

        if path and SUSPICIOUS_PATH_RE.search(path):
            suspicious_paths[path] += 1
            is_interesting = True

        if ua and SCANNER_UA_RE.search(ua):
            scanner_uas.add(ua)
            is_interesting = True

        if method in SUSPICIOUS_METHODS:
            is_interesting = True

        if status in (400, 401, 403, 404, 408, 500, 501):
            is_interesting = True

        snippet = {
            "record_id": e["record_id"],
            "time": _ms_to_iso(e["event_time_ms"]),
            "method": method,
            "path": path,
            "status": status,
            "user_agent": ua[:120],
            "anomalies": ev_anomalies,
            "raw": e["raw"][:240],
        }
        if is_interesting and len(interesting_samples) < 12:
            interesting_samples.append(snippet)
        elif len(samples) < 5:
            samples.append(snippet)

    event_count = len(events)
    ratio_4xx = round(count_4xx / event_count, 3)
    ratio_5xx = round(count_5xx / event_count, 3)
    rpm = round(event_count / duration_min, 2)
    is_internal = src_ip in SAFE_IPS

    # Deterministic pre-triage signal extraction & risk score (0-100)
    signals = []
    score = 0.0

    if scanner_uas:
        signals.append(f"known_scanner_ua:{len(scanner_uas)}")
        score += 35.0
    if suspicious_paths:
        signals.append(f"suspicious_paths:{len(suspicious_paths)}")
        score += min(35.0, 10.0 + 5.0 * len(suspicious_paths))
    if anomalies.get("tls_on_http_port"):
        signals.append(f"tls_on_http_port:{anomalies['tls_on_http_port']}")
        score += 18.0
    if anomalies.get("binary_or_escaped_request_line") or anomalies.get("malformed_request_line"):
        cnt = anomalies.get("binary_or_escaped_request_line", 0) + anomalies.get("malformed_request_line", 0)
        signals.append(f"malformed_request:{cnt}")
        score += 15.0
    if anomalies.get("non_standard_http_method"):
        signals.append(f"non_standard_method:{anomalies['non_standard_http_method']}")
        score += 18.0
    if anomalies.get("empty_request_line"):
        signals.append(f"empty_request_line:{anomalies['empty_request_line']}")
        score += 8.0
    if any(m in methods for m in SUSPICIOUS_METHODS):
        found = sorted(m for m in SUSPICIOUS_METHODS if m in methods)
        signals.append(f"risky_http_methods:{','.join(found)}")
        score += 15.0
    if event_count >= 50 or rpm >= 20:
        signals.append(f"high_request_rate:{rpm}_rpm")
        score += min(25.0, 10.0 + (rpm / 10.0))
    if count_4xx >= 5 or ratio_4xx >= 0.4:
        signals.append(f"elevated_4xx:{count_4xx}")
        score += 15.0
    if count_5xx >= 1:
        signals.append(f"server_5xx:{count_5xx}")
        score += 10.0
    if len(paths) >= 15:
        signals.append(f"path_enumeration:{len(paths)}")
        score += 15.0
    if is_internal:
        signals.append("internal_safe_ip")
        score = min(score, 10.0)

    score = round(min(100.0, score), 1)
    severity = _severity_from_score(score)

    short_run = run_id.split("_")[0]
    case_id = f"CASE-{short_run}-{src_ip.replace(':', '_')}-{window_idx:03d}"

    return {
        "case_id": case_id,
        "run_id": run_id,
        "src_ip": src_ip,
        "window_start_ms": start_ms,
        "window_end_ms": end_ms,
        "event_count": event_count,
        "severity": severity,
        "risk_score": score,
        "is_internal": is_internal,
        "status": "new",
        "signals": signals,
        "features": {
            "window_start": _ms_to_iso(start_ms),
            "window_end": _ms_to_iso(end_ms),
            "duration_min": round(duration_min, 2),
            "requests_per_min": rpm,
            "unique_paths": len(paths),
            "unique_user_agents": len(user_agents),
            "methods": dict(methods.most_common(10)),
            "status_counts": dict(statuses.most_common(10)),
            "count_4xx": count_4xx,
            "count_5xx": count_5xx,
            "ratio_4xx": ratio_4xx,
            "ratio_5xx": ratio_5xx,
            "anomalies": dict(anomalies),
            "top_suspicious_paths": [p for p, _ in suspicious_paths.most_common(10)],
            "scanner_user_agents": sorted(scanner_uas)[:5],
            "sample_events": (interesting_samples + samples)[:12],
        },
    }


def correlate_run(
    store: IncidentMemoryStore,
    run_id: str,
    window_seconds: int = DEFAULT_CORRELATION_WINDOW_SECONDS,
) -> dict:
    """Group valid OCSF events for a run into time-windowed cases by source IP."""
    events = store.fetch_valid_events(run_id)
    window_ms = max(1, window_seconds) * 1000

    grouped: dict[tuple[str, int], list[dict]] = defaultdict(list)
    for event in events:
        if event["event_time_ms"] is None:
            continue
        bucket = event["event_time_ms"] // window_ms
        grouped[(event["src_ip"], bucket)].append(event)

    severity_counts = Counter()
    cases_created = 0
    window_counter: dict[str, int] = defaultdict(int)

    for (src_ip, _bucket), group_events in sorted(grouped.items()):
        window_counter[src_ip] += 1
        case = _build_case(run_id, src_ip, window_counter[src_ip], group_events)
        record_ids = [e["record_id"] for e in group_events]
        store.save_case(case, record_ids)
        severity_counts[case["severity"]] += 1
        cases_created += 1

    store.commit()

    return {
        "run_id": run_id,
        "cases_created": cases_created,
        "unique_source_ips": len(window_counter),
        "severity_counts": dict(severity_counts),
        "top_cases": [
            {
                "case_id": c["case_id"],
                "src_ip": c["src_ip"],
                "severity": c["severity"],
                "risk_score": c["risk_score"],
                "event_count": c["event_count"],
                "signals": c["signals"],
            }
            for c in store.list_cases(run_id=run_id, limit=10)
        ],
    }
