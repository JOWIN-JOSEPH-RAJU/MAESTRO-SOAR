"""Four specialized SLM agents for MAESTRO: Log Analysis, UEBA, CTI, Threat Classification."""
import json
import math
import re
import time

from maestro.llm.providers import LLMClient
from maestro.memory.store import IncidentMemoryStore, utc_now

CTI_SIGNATURES = [
    {
        "name": "Censys / Masscan Internet Scanner",
        "pattern": re.compile(r"(censys|masscan|ivre-masscan|zgrab)", re.I),
        "mitre": ["T1595", "T1046"],
        "risk": "high",
        "note": "Known automated internet-wide port/service scanner.",
    },
    {
        "name": "Palo Alto Cortex Expanse Recon",
        "pattern": re.compile(r"(expanse|palo alto)", re.I),
        "mitre": ["T1595"],
        "risk": "medium",
        "note": "External attack-surface discovery crawler probing exposed HTTP/TLS services.",
    },
    {
        "name": "Web Vulnerability Scanner",
        "pattern": re.compile(r"(nikto|sqlmap|wpscan|nuclei|acunetix|nessus|openvas|dirbuster|gobuster)", re.I),
        "mitre": ["T1595.002", "T1190"],
        "risk": "critical",
        "note": "Active web vulnerability exploitation/discovery tool.",
    },
    {
        "name": "Sensitive File / CMS Probe",
        "pattern": re.compile(r"(\.env|\.git|wp-admin|wp-login|phpmyadmin|actuator|boaform|hnap1|setup\.cgi)", re.I),
        "mitre": ["T1595.002", "CWE-200"],
        "risk": "high",
        "note": "Automated probe targeting credentials, CMS admins, or exposed config files.",
    },
    {
        "name": "Exploit / Traversal Indicator",
        "pattern": re.compile(r"(\.\./|/etc/passwd|cmd=|union\+select|eval\(|shell)", re.I),
        "mitre": ["T1190", "CWE-22"],
        "risk": "critical",
        "note": "Direct exploitation or path-traversal payload observed in URI.",
    },
    {
        "name": "Login / Credential Endpoint Targeting",
        "pattern": re.compile(r"(login\.asp|login\.cgi|login\.php|j_security_check|/login\b|wp-login)", re.I),
        "mitre": ["T1110"],
        "risk": "high",
        "note": "Requests targeting authentication endpoints suggestive of credential guessing.",
    },
]

# Known scanner ASN/prefix heuristics observed in public internet background scans.
KNOWN_SCANNER_PREFIXES = (
    ("66.132.", "Known Censys/security research scanning block (66.132.0.0/16)"),
    ("162.142.125.", "Known Censys scanning subnet (162.142.125.0/24)"),
    ("167.94.138.", "Known Censys scanning subnet (167.94.138.0/24)"),
    ("167.94.146.", "Known Censys scanning subnet (167.94.146.0/24)"),
    ("206.168.34.", "Known Censys scanning subnet (206.168.34.0/24)"),
    ("199.45.155.", "Known Censys scanning subnet (199.45.155.0/24)"),
)


def _severity_from_value(val: float) -> str:
    if val >= 0.80:
        return "critical"
    if val >= 0.60:
        return "high"
    if val >= 0.35:
        return "medium"
    if val >= 0.15:
        return "low"
    return "benign"


def _evidence_refs(case: dict, limit: int = 5) -> list[str]:
    samples = case.get("features", {}).get("sample_events", [])
    return [s["record_id"] for s in samples[:limit] if s.get("record_id")]


def _maybe_neural_summary(llm: LLMClient, agent_name: str, case: dict, baseline_result: dict) -> dict:
    """Optionally refine finding text/confidence with a real SLM/LLM when configured."""
    if not llm.is_neural:
        return baseline_result

    system_prompt = (
        f"You are the {agent_name} specialist SLM inside MAESTRO SOC. "
        "Return strict JSON with keys: finding (string, <=3 sentences), "
        "uncertainty (string), confidence (float 0..1), severity (benign|low|medium|high|critical)."
    )
    user_prompt = json.dumps(
        {
            "case_id": case["case_id"],
            "src_ip": case["src_ip"],
            "signals": case["signals"],
            "features": {
                k: v
                for k, v in case["features"].items()
                if k != "sample_events"
            },
            "sample_events": case["features"].get("sample_events", [])[:4],
            "local_analysis": baseline_result,
        },
        ensure_ascii=False,
    )
    resp = llm.generate_json(system_prompt, user_prompt)
    if resp is None:
        return baseline_result
    try:
        parsed = json.loads(resp.text)
        updated = dict(baseline_result)
        updated["finding"] = str(parsed.get("finding") or updated["finding"])
        updated["uncertainty"] = str(parsed.get("uncertainty") or updated["uncertainty"])
        if parsed.get("severity") in {"benign", "low", "medium", "high", "critical"}:
            updated["severity"] = parsed["severity"]
        conf = float(parsed.get("confidence", updated["confidence"]))
        updated["confidence"] = round(max(0.0, min(1.0, conf)), 3)
        updated["model_name"] = f"{resp.provider}:{resp.model}"
        updated["latency_ms"] = round(updated["latency_ms"] + resp.latency_ms, 2)
        return updated
    except Exception:
        return baseline_result


def compute_population_baseline(store: IncidentMemoryStore, run_id: str) -> dict:
    """Compute run-wide baseline stats for genuine statistical UEBA z-scores."""
    rows = store.conn.execute(
        "SELECT event_count, features_json FROM cases WHERE run_id = ?", (run_id,)
    ).fetchall()
    if not rows:
        return {"mean_events": 1.0, "std_events": 1.0, "mean_rpm": 1.0, "std_rpm": 1.0,
                "mean_paths": 1.0, "std_paths": 1.0, "mean_4xx": 0.0, "std_4xx": 0.1, "n": 0}

    events, rpms, paths, r4xx = [], [], [], []
    for r in rows:
        feats = json.loads(r["features_json"])
        events.append(float(r["event_count"]))
        rpms.append(float(feats.get("requests_per_min", 0.0)))
        paths.append(float(feats.get("unique_paths", 0.0)))
        r4xx.append(float(feats.get("ratio_4xx", 0.0)))

    def stats(vals):
        mean = sum(vals) / len(vals)
        var = sum((x - mean) ** 2 for x in vals) / max(len(vals), 1)
        return mean, max(math.sqrt(var), 0.1)

    me, se = stats(events)
    mr, sr = stats(rpms)
    mp, sp = stats(paths)
    m4, s4 = stats(r4xx)
    return {
        "n": len(rows),
        "mean_events": me, "std_events": se,
        "mean_rpm": mr, "std_rpm": sr,
        "mean_paths": mp, "std_paths": sp,
        "mean_4xx": m4, "std_4xx": s4,
    }


def run_log_analysis_slm(case: dict, llm: LLMClient) -> dict:
    t0 = time.perf_counter()
    f = case["features"]
    anomalies = f.get("anomalies", {})
    methods = f.get("methods", {})
    susp = f.get("top_suspicious_paths", [])
    refs = _evidence_refs(case, limit=6)

    score = 0.05
    notes = []
    if anomalies.get("tls_on_http_port"):
        score += 0.25
        notes.append(f"{anomalies['tls_on_http_port']} TLS handshake probe(s) sent to plaintext HTTP port")
    if anomalies.get("binary_or_escaped_request_line") or anomalies.get("malformed_request_line"):
        cnt = anomalies.get("binary_or_escaped_request_line", 0) + anomalies.get("malformed_request_line", 0)
        score += 0.20
        notes.append(f"{cnt} malformed/binary request line(s)")
    if anomalies.get("non_standard_http_method"):
        score += 0.22
        notes.append(f"{anomalies['non_standard_http_method']} non-standard HTTP method(s)")
    if anomalies.get("empty_request_line"):
        score += 0.08
        notes.append(f"{anomalies['empty_request_line']} empty HTTP request line(s) (408/drop)")
    if susp:
        score += min(0.35, 0.12 + 0.04 * len(susp))
        notes.append(f"targeted suspicious URI(s): {', '.join(susp[:4])}")
    if f.get("count_5xx", 0) > 0:
        score += 0.20
        notes.append(f"{f['count_5xx']} server 5xx response(s)")
    if f.get("count_4xx", 0) >= 3:
        score += 0.15
        notes.append(f"{f['count_4xx']} client 4xx error(s) (ratio {f.get('ratio_4xx', 0):.0%})")
    risky = [m for m in methods if m in {"PRI", "DEBUG", "TRACE", "CONNECT", "PUT", "DELETE", "PURGE"}]
    if risky:
        score += 0.15
        notes.append(f"risky HTTP method(s): {', '.join(sorted(risky))}")
    if case.get("is_internal"):
        score = min(score, 0.10)
        notes.append("loopback/internal safe source")

    score = min(0.98, score)
    conf = round(min(0.96, 0.55 + 0.04 * min(len(refs), 6) + (0.15 if notes else 0.0)), 3)
    finding = (
        f"Log analysis of {case['event_count']} OCSF event(s) from {case['src_ip']}: "
        + ("; ".join(notes) + "." if notes else "routine HTTP traffic without structural anomalies.")
    )
    uncertainty = (
        "Limited to Apache HTTP access logs; request bodies and backend app logs unavailable."
        if susp or f.get("count_5xx", 0) > 0
        else "Low uncertainty for observed HTTP header metadata."
    )

    result = {
        "agent_name": "log_analysis",
        "model_name": "maestro-slm-log-v1 (local)",
        "severity": _severity_from_value(score),
        "confidence": conf,
        "label": "anomalous_http_activity" if score >= 0.35 else "normal_http_activity",
        "finding": finding,
        "evidence_refs": refs,
        "uncertainty": uncertainty,
        "details": {"score": round(score, 3), "anomalies": anomalies, "risky_methods": risky},
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    return _maybe_neural_summary(llm, "Log Analysis", case, result)


def run_ueba_slm(case: dict, baseline: dict, llm: LLMClient) -> dict:
    t0 = time.perf_counter()
    f = case["features"]
    refs = _evidence_refs(case, limit=4)

    z_events = (case["event_count"] - baseline["mean_events"]) / baseline["std_events"]
    z_rpm = (f.get("requests_per_min", 0.0) - baseline["mean_rpm"]) / baseline["std_rpm"]
    z_paths = (f.get("unique_paths", 0.0) - baseline["mean_paths"]) / baseline["std_paths"]
    z_4xx = (f.get("ratio_4xx", 0.0) - baseline["mean_4xx"]) / baseline["std_4xx"]

    max_z = max(z_events, z_rpm, z_paths, z_4xx, 0.0)
    # Normalize z-score cleanly into [0, 1].
    anomaly_score = 1.0 - math.exp(-max_z / 2.5) if max_z > 0 else 0.05
    if f.get("unique_user_agents", 1) >= 3:
        anomaly_score = min(1.0, anomaly_score + 0.15)
    if case.get("is_internal"):
        anomaly_score = min(anomaly_score, 0.10)

    deviations = []
    if z_rpm >= 1.5:
        deviations.append(f"request rate {f.get('requests_per_min')} rpm (z={z_rpm:.1f})")
    if z_paths >= 1.5:
        deviations.append(f"{f.get('unique_paths')} unique paths (z={z_paths:.1f})")
    if z_4xx >= 1.5:
        deviations.append(f"4xx ratio {f.get('ratio_4xx', 0):.0%} (z={z_4xx:.1f})")
    if f.get("unique_user_agents", 1) >= 3:
        deviations.append(f"user-agent switching ({f['unique_user_agents']} agents)")

    if deviations:
        finding = (
            f"Entity {case['src_ip']} deviates strongly from the run baseline "
            f"(n={baseline['n']} windows): " + ", ".join(deviations) + "."
        )
        label = "anomalous_entity_behavior"
    else:
        finding = (
            f"Entity {case['src_ip']} behaves within normal baseline bounds "
            f"(max z={max_z:.1f} across n={baseline['n']} windows)."
        )
        label = "baseline_normal"

    conf = round(min(0.95, 0.60 + (0.20 if baseline["n"] >= 50 else 0.0) + min(max_z, 5.0) * 0.03), 3)
    result = {
        "agent_name": "ueba",
        "model_name": "maestro-slm-ueba-v1 (z-score baseline)",
        "severity": _severity_from_value(anomaly_score),
        "confidence": conf,
        "label": label,
        "finding": finding,
        "evidence_refs": refs,
        "uncertainty": "Statistical baseline uses single-run history; longer multi-day profiling would refine seasonality.",
        "details": {
            "anomaly_score": round(anomaly_score, 3),
            "z_events": round(z_events, 2),
            "z_rpm": round(z_rpm, 2),
            "z_unique_paths": round(z_paths, 2),
            "z_ratio_4xx": round(z_4xx, 2),
            "baseline_windows": baseline["n"],
        },
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    return _maybe_neural_summary(llm, "UEBA", case, result)


def run_cti_slm(case: dict, llm: LLMClient) -> dict:
    t0 = time.perf_counter()
    f = case["features"]
    refs = _evidence_refs(case, limit=5)

    text_blob = " ".join(
        [
            " ".join(f.get("scanner_user_agents", [])),
            " ".join(f.get("top_suspicious_paths", [])),
            " ".join(s.get("user_agent", "") + " " + s.get("path", "") for s in f.get("sample_events", [])),
        ]
    )

    matches = []
    mitre_ids = set()
    rank = {"benign": 0.05, "low": 0.25, "medium": 0.45, "high": 0.70, "critical": 0.90}
    max_score = 0.05

    for prefix, note in KNOWN_SCANNER_PREFIXES:
        if case["src_ip"].startswith(prefix):
            matches.append({"indicator": prefix + "*", "name": "Known Scanner Prefix", "note": note, "risk": "high"})
            mitre_ids.add("T1595")
            max_score = max(max_score, 0.72)

    for sig in CTI_SIGNATURES:
        hit = sig["pattern"].search(text_blob)
        if hit:
            matches.append({
                "indicator": hit.group(0),
                "name": sig["name"],
                "note": sig["note"],
                "risk": sig["risk"],
                "mitre": sig["mitre"],
            })
            mitre_ids.update(sig["mitre"])
            max_score = max(max_score, rank[sig["risk"]])

    if f.get("anomalies", {}).get("tls_on_http_port") or f.get("methods", {}).get("PRI"):
        mitre_ids.add("T1046")
        max_score = max(max_score, 0.55)

    if case.get("is_internal"):
        max_score = 0.05

    if matches:
        names = ", ".join(sorted({m["name"] for m in matches}))
        finding = (
            f"CTI matched {len(matches)} indicator(s) for {case['src_ip']}: {names}. "
            f"Mapped ATT&CK/CWE refs: {', '.join(sorted(mitre_ids)) or 'none'}."
        )
        label = "known_threat_indicator"
        conf = round(min(0.95, 0.65 + 0.08 * min(len(matches), 4)), 3)
    else:
        finding = (
            f"No direct CTI signature match for {case['src_ip']} in local IOC catalog"
            + (f" (protocol probes map to {', '.join(sorted(mitre_ids))})." if mitre_ids else ".")
        )
        label = "no_ioc_match"
        conf = 0.62 if mitre_ids else 0.70

    result = {
        "agent_name": "cti_analysis",
        "model_name": "maestro-slm-cti-v1 (local STIX/IOC catalog)",
        "severity": _severity_from_value(max_score),
        "confidence": conf,
        "label": label,
        "finding": finding,
        "evidence_refs": refs,
        "uncertainty": "Uses offline local CTI/IOC catalog; live VirusTotal/AbuseIPDB/MISP feeds can be plugged in.",
        "details": {"matches": matches, "mitre_ids": sorted(mitre_ids), "score": round(max_score, 3)},
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    return _maybe_neural_summary(llm, "CTI Analysis", case, result)


def run_threat_classification_slm(
    case: dict,
    log_finding: dict,
    ueba_finding: dict,
    cti_finding: dict,
    llm: LLMClient,
) -> dict:
    t0 = time.perf_counter()
    f = case["features"]
    refs = _evidence_refs(case, limit=6)

    scores = {
        "web_application_scanning": 0.05,
        "recon_protocol_probing": 0.05,
        "exploit_sensitive_file_probe": 0.05,
        "dos_or_traffic_burst": 0.05,
        "credential_login_abuse": 0.05,
        "benign_or_internal": 0.10,
    }

    if case.get("is_internal"):
        scores["benign_or_internal"] = 0.92
    else:
        if f.get("unique_paths", 0) >= 15 or f.get("scanner_user_agents"):
            scores["web_application_scanning"] += 0.60
        if f.get("top_suspicious_paths"):
            scores["web_application_scanning"] += 0.25
            scores["exploit_sensitive_file_probe"] += 0.35
        if any(k in " ".join(f.get("top_suspicious_paths", [])).lower() for k in ("login", "j_security_check", "wp-login")):
            scores["credential_login_abuse"] += 0.55
        if f.get("anomalies", {}).get("tls_on_http_port") or f.get("anomalies", {}).get("non_standard_http_method"):
            scores["recon_protocol_probing"] += 0.65
        if f.get("requests_per_min", 0) >= 100 or case["event_count"] >= 200:
            scores["dos_or_traffic_burst"] += 0.70
        if f.get("count_5xx", 0) > 0:
            scores["exploit_sensitive_file_probe"] += 0.35
        if any(m in f.get("methods", {}) for m in ("PUT", "DELETE", "DEBUG", "TRACE", "PURGE")):
            scores["exploit_sensitive_file_probe"] += 0.25

        max_attack = max(v for k, v in scores.items() if k != "benign_or_internal")
        if max_attack >= 0.35:
            scores["benign_or_internal"] = 0.04
        else:
            scores["benign_or_internal"] = 0.78

    total = sum(scores.values())
    probs = {k: round(v / total, 3) for k, v in scores.items()}
    top_label, top_prob = max(probs.items(), key=lambda item: item[1])

    combined_risk = max(
        log_finding["details"].get("score", 0.0),
        ueba_finding["details"].get("anomaly_score", 0.0),
        cti_finding["details"].get("score", 0.0),
        case["risk_score"] / 100.0,
    )
    if top_label == "benign_or_internal":
        severity = "benign"
    else:
        severity = _severity_from_value(combined_risk)

    conf = round(min(0.96, max(top_prob, 0.50) * (0.95 if not case.get("is_internal") else 1.0)), 3)
    finding = (
        f"Classified incident as '{top_label.replace('_', ' ')}' "
        f"(p={top_prob:.2f}, severity={severity}) based on HTTP telemetry, "
        f"UEBA deviation ({ueba_finding['label']}), and CTI ({cti_finding['label']})."
    )
    second_label, second_prob = sorted(probs.items(), key=lambda item: item[1], reverse=True)[1]
    uncertainty = (
        f"Secondary hypothesis: '{second_label.replace('_', ' ')}' (p={second_prob:.2f})."
        if second_prob >= 0.15
        else "Clear separation between top threat class and alternatives."
    )

    result = {
        "agent_name": "threat_classification",
        "model_name": "maestro-slm-classifier-v1 (weighted ensemble)",
        "severity": severity,
        "confidence": conf,
        "label": top_label,
        "finding": finding,
        "evidence_refs": refs,
        "uncertainty": uncertainty,
        "details": {"probabilities": probs, "combined_risk": round(combined_risk, 3)},
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    return _maybe_neural_summary(llm, "Threat Classification", case, result)


def run_all_slms(
    case: dict,
    baseline: dict,
    llm: LLMClient,
    store: IncidentMemoryStore,
) -> list[dict]:
    """Execute all 4 specialist SLMs sequentially (8 GB M1 safe) and persist findings."""
    log_res = run_log_analysis_slm(case, llm)
    ueba_res = run_ueba_slm(case, baseline, llm)
    cti_res = run_cti_slm(case, llm)
    clf_res = run_threat_classification_slm(case, log_res, ueba_res, cti_res, llm)
    findings = [log_res, ueba_res, cti_res, clf_res]

    # Replace any prior findings for clean re-analysis.
    store.conn.execute("DELETE FROM slm_findings WHERE case_id = ?", (case["case_id"],))
    now = utc_now()
    for item in findings:
        store.conn.execute(
            """
            INSERT INTO slm_findings (
                case_id, agent_name, model_name, severity, confidence,
                finding, label, evidence_refs_json, uncertainty,
                raw_output_json, latency_ms, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case["case_id"],
                item["agent_name"],
                item["model_name"],
                item["severity"],
                item["confidence"],
                item["finding"],
                item["label"],
                json.dumps(item["evidence_refs"]),
                item["uncertainty"],
                json.dumps(item),
                item["latency_ms"],
                now,
            ),
        )
    store.commit()
    return findings
