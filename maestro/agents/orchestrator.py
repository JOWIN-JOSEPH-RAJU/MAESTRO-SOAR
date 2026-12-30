"""LLM Orchestrator coordinating 4 SLMs, Shared Memory, and RAG Knowledge Retrieval."""
import json
import time

from maestro.llm.providers import LLMClient
from maestro.memory.store import IncidentMemoryStore, utc_now
from maestro.rag.knowledge_base import RAGKnowledgeBase

VALID_ACTIONS = frozenset({
    "block_ip",
    "rate_limit_ip",
    "isolate_endpoint",
    "disable_account",
    "alert_escalate",
    "monitor",
})


def _build_rag_query(case: dict, findings: list[dict]) -> str:
    tokens = list(case.get("signals", []))
    tokens.extend(case["features"].get("top_suspicious_paths", [])[:5])
    tokens.extend(case["features"].get("scanner_user_agents", [])[:2])
    for item in findings:
        tokens.append(item.get("label", ""))
        tokens.extend(item.get("details", {}).get("mitre_ids", []))
    return " ".join(str(t).replace(":", " ").replace(",", " ") for t in tokens if t)


def _deterministic_decision(case: dict, findings: list[dict], rag_result: dict) -> dict:
    clf = next((x for x in findings if x["agent_name"] == "threat_classification"), {})
    cti = next((x for x in findings if x["agent_name"] == "cti_analysis"), {})
    ueba = next((x for x in findings if x["agent_name"] == "ueba"), {})
    f = case["features"]

    top_label = clf.get("label", "unknown")
    severity = clf.get("severity", case["severity"])
    base_conf = float(clf.get("confidence", 0.6))
    evidence_refs = list(
        dict.fromkeys(ref for item in findings for ref in item.get("evidence_refs", []))
    )[:8]

    target_type = "ip"
    target_value = case["src_ip"]

    # Choose concrete SOAR response action based on correlated SLM evidence.
    if case.get("is_internal"):
        proposed_action = "monitor"
        hypothesis = (
            f"Internal/loopback entity {case['src_ip']} generated routine traffic "
            f"({case['event_count']} events); no malicious intent established."
        )
        rationale = "Per POL-SAFE-001, internal loopback traffic is logged and monitored only."
        conf = max(base_conf, 0.90)
    elif top_label == "exploit_sensitive_file_probe" and f.get("count_5xx", 0) > 0:
        proposed_action = "isolate_endpoint"
        target_type = "endpoint"
        target_value = "apache-web-01"
        hypothesis = (
            f"Suspected active web exploitation from {case['src_ip']} "
            f"({len(f.get('top_suspicious_paths', []))} sensitive URI probes with server 5xx errors)."
        )
        rationale = (
            "Multiple specialist SLMs flagged exploit/sensitive-path probes accompanied by 5xx errors. "
            "Proposing endpoint isolation (requires SOC analyst approval per POL-AUTH-002) and IP containment."
        )
        conf = min(0.95, base_conf + 0.08)
    elif top_label == "credential_login_abuse":
        proposed_action = "disable_account"
        target_type = "account"
        target_value = f"targeted_web_auth@{case['src_ip']}"
        hypothesis = (
            f"Potential credential/login attack from {case['src_ip']} targeting authentication endpoints."
        )
        rationale = (
            "Login endpoint targeting detected across correlated requests. "
            "Proposing temporary account protection/lockout pending SOC analyst approval (PB-AUTH-003)."
        )
        conf = min(0.90, base_conf + 0.05)
    elif severity == "critical" or (
        top_label in {"web_application_scanning", "dos_or_traffic_burst"} and case["risk_score"] >= 70
    ):
        proposed_action = "block_ip"
        hypothesis = (
            f"High-confidence {top_label.replace('_', ' ')} campaign from {case['src_ip']} "
            f"({case['event_count']} events, {f.get('requests_per_min')} rpm, "
            f"{f.get('unique_paths')} unique paths)."
        )
        rationale = (
            f"Correlated evidence across Log Analysis, UEBA ({ueba.get('label')}), and CTI ({cti.get('label')}) "
            "meets Playbook PB-SCAN-001 criteria to block the external source IP."
        )
        conf = min(0.95, max(base_conf, 0.84))
    elif severity == "high":
        proposed_action = "rate_limit_ip"
        hypothesis = (
            f"Elevated suspicious activity ({top_label.replace('_', ' ')}) from {case['src_ip']} "
            f"warranting traffic throttling."
        )
        rationale = "High severity without confirmed server compromise; rate-limiting reduces risk with minimal blast radius."
        conf = min(0.88, max(base_conf, 0.72))
    elif severity == "medium":
        proposed_action = "alert_escalate"
        hypothesis = f"Moderate anomalous probing ({top_label.replace('_', ' ')}) from {case['src_ip']}."
        rationale = "Insufficient confidence for automated blocking; escalate alert for analyst awareness."
        conf = max(0.60, base_conf)
    else:
        proposed_action = "monitor"
        hypothesis = f"Low-risk activity from {case['src_ip']}; no immediate containment required."
        rationale = "Retain in telemetry and monitor for escalation across future windows."
        conf = max(0.70, base_conf)

    return {
        "hypothesis": hypothesis,
        "proposed_action": proposed_action,
        "target_type": target_type,
        "target_value": target_value,
        "confidence": round(conf, 3),
        "rationale": rationale,
        "evidence_refs": evidence_refs,
        "rag_refs": [
            {"id": r["id"], "title": r["title"], "category": r["category"], "score": r["score"]}
            for r in rag_result["results"]
        ],
        "retrieval_gaps": rag_result["retrieval_gaps"],
        "provider": "local_engine",
        "model_name": "maestro-orchestrator-v1 (hybrid local)",
        "latency_ms": 0.0,
    }


def orchestrate_case(
    case: dict,
    findings: list[dict],
    rag: RAGKnowledgeBase,
    llm: LLMClient,
    store: IncidentMemoryStore,
) -> dict:
    """Synthesize SLM findings + RAG context + Shared Memory into an actionable proposal."""
    t0 = time.perf_counter()
    query = _build_rag_query(case, findings)
    rag_result = rag.retrieve(query, top_k=5)

    decision = _deterministic_decision(case, findings, rag_result)

    # Upgrade reasoning with neural LLM orchestrator when API key or Ollama is available.
    if llm.is_neural:
        system_prompt = (
            "You are the MAESTRO LLM Orchestrator coordinating 4 specialist SLMs. "
            "Given the case evidence, SLM findings, and RAG references, respond in strict JSON with keys: "
            "hypothesis (str), proposed_action (one of block_ip, rate_limit_ip, isolate_endpoint, "
            "disable_account, alert_escalate, monitor), target_type (ip|endpoint|account), "
            "target_value (str), confidence (float 0..1), rationale (str), "
            "evidence_refs (list of record_id strings from input ONLY)."
        )
        user_prompt = json.dumps(
            {
                "case_id": case["case_id"],
                "src_ip": case["src_ip"],
                "is_internal": case["is_internal"],
                "severity": case["severity"],
                "risk_score": case["risk_score"],
                "signals": case["signals"],
                "slm_findings": [
                    {k: f_item[k] for k in ("agent_name", "severity", "confidence", "label", "finding", "evidence_refs")}
                    for f_item in findings
                ],
                "rag_context": rag_result["results"],
                "retrieval_gaps": rag_result["retrieval_gaps"],
            },
            ensure_ascii=False,
        )
        resp = llm.generate_json(system_prompt, user_prompt)
        if resp is not None:
            try:
                parsed = json.loads(resp.text)
                if parsed.get("proposed_action") in VALID_ACTIONS:
                    decision["proposed_action"] = parsed["proposed_action"]
                if parsed.get("target_type") in {"ip", "endpoint", "account"}:
                    decision["target_type"] = parsed["target_type"]
                if parsed.get("target_value"):
                    decision["target_value"] = str(parsed["target_value"])
                decision["hypothesis"] = str(parsed.get("hypothesis") or decision["hypothesis"])
                decision["rationale"] = str(parsed.get("rationale") or decision["rationale"])
                decision["confidence"] = round(
                    max(0.0, min(1.0, float(parsed.get("confidence", decision["confidence"])))), 3
                )
                if isinstance(parsed.get("evidence_refs"), list) and parsed["evidence_refs"]:
                    decision["evidence_refs"] = [str(r) for r in parsed["evidence_refs"]][:8]
                decision["provider"] = resp.provider
                decision["model_name"] = resp.model
                decision["latency_ms"] = resp.latency_ms
            except Exception:
                pass

    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    decision["latency_ms"] = max(decision["latency_ms"], total_ms)

    store.conn.execute("DELETE FROM orchestrator_decisions WHERE case_id = ?", (case["case_id"],))
    cursor = store.conn.execute(
        """
        INSERT INTO orchestrator_decisions (
            case_id, provider, model_name, hypothesis, proposed_action,
            target_type, target_value, confidence, rationale,
            evidence_refs_json, rag_refs_json, retrieval_gaps_json,
            latency_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            case["case_id"],
            decision["provider"],
            decision["model_name"],
            decision["hypothesis"],
            decision["proposed_action"],
            decision["target_type"],
            decision["target_value"],
            decision["confidence"],
            decision["rationale"],
            json.dumps(decision["evidence_refs"]),
            json.dumps(decision["rag_refs"]),
            json.dumps(decision["retrieval_gaps"]),
            decision["latency_ms"],
            utc_now(),
        ),
    )
    decision["decision_id"] = cursor.lastrowid
    store.commit()
    return decision
