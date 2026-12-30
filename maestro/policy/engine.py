"""Deterministic Validation and Policy Controller (POL-SAFE-001, POL-AUTH-002, POL-EVID-003)."""
import json

from maestro.config import SAFE_IPS
from maestro.memory.store import IncidentMemoryStore, utc_now

HIGH_IMPACT_ACTIONS = frozenset({"isolate_endpoint", "disable_account"})
CONTAINMENT_ACTIONS = frozenset({"block_ip", "rate_limit_ip", "isolate_endpoint", "disable_account"})


def validate_and_authorize(
    case: dict,
    decision: dict,
    store: IncidentMemoryStore,
) -> dict:
    """Verify evidence grounding, safelists, confidence, and authorization rules.

    Verdicts:
      - 'execution_permitted': Safe to run automatically in SOAR executor.
      - 'approval_required':   Must wait for SOC analyst Approve/Reject/Modify.
      - 'blocked':             Denied by deterministic policy (e.g., safe IP or missing evidence).
    """
    action = decision["proposed_action"]
    target_type = decision.get("target_type", "ip")
    target_value = str(decision.get("target_value", case["src_ip"]))
    confidence = float(decision.get("confidence", 0.0))
    cited = list(decision.get("evidence_refs") or [])

    reasons = []
    verdict = "execution_permitted"

    # 1. POL-EVID-003: Verify every cited evidence ref exists in Shared Memory for this case.
    valid_refs = set()
    if cited:
        placeholders = ",".join("?" for _ in cited)
        rows = store.conn.execute(
            f"SELECT record_id FROM case_events WHERE case_id = ? AND record_id IN ({placeholders})",
            [case["case_id"], *cited],
        ).fetchall()
        valid_refs = {r["record_id"] for r in rows}

    if action in CONTAINMENT_ACTIONS and not valid_refs:
        verdict = "blocked"
        reasons.append("POL-EVID-003: No verified event evidence cited in Shared Memory.")
    else:
        reasons.append(f"POL-EVID-003: Verified {len(valid_refs)} evidence record(s).")

    # 2. POL-SAFE-001: Never block/isolate/rate-limit safelisted loopback or internal IPs.
    if verdict != "blocked" and action in CONTAINMENT_ACTIONS:
        if target_type == "ip" and (target_value in SAFE_IPS or case.get("is_internal")):
            verdict = "blocked"
            reasons.append(f"POL-SAFE-001: Target '{target_value}' is on protected safelist.")

    # 3. POL-AUTH-002: Blast-radius & confidence authorization gate.
    if verdict != "blocked":
        if action in HIGH_IMPACT_ACTIONS:
            verdict = "approval_required"
            reasons.append(
                f"POL-AUTH-002: High-impact action '{action}' always requires SOC analyst approval."
            )
        elif action == "block_ip":
            if case["severity"] == "critical" and confidence >= 0.80:
                verdict = "execution_permitted"
                reasons.append(
                    f"POL-AUTH-002: Critical external scan with confidence {confidence:.2f} >= 0.80 permitted for auto-block."
                )
            else:
                verdict = "approval_required"
                reasons.append(
                    f"POL-AUTH-002: block_ip requires analyst approval when severity={case['severity']} or confidence={confidence:.2f} < 0.80."
                )
        elif action == "rate_limit_ip":
            if confidence >= 0.65:
                verdict = "execution_permitted"
                reasons.append(f"POL-AUTH-002: rate_limit_ip permitted (confidence {confidence:.2f}).")
            else:
                verdict = "approval_required"
                reasons.append("POL-AUTH-002: Low confidence for rate_limit_ip; analyst review required.")
        elif action in {"alert_escalate", "monitor"}:
            verdict = "execution_permitted"
            reasons.append(f"Non-destructive action '{action}' permitted automatically.")

    cursor = store.conn.execute(
        """
        INSERT INTO policy_checks (
            case_id, decision_id, verdict, reasons_json, created_at
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (
            case["case_id"],
            decision.get("decision_id"),
            verdict,
            json.dumps(reasons),
            utc_now(),
        ),
    )
    check_id = cursor.lastrowid
    store.commit()

    return {
        "policy_check_id": check_id,
        "verdict": verdict,
        "reasons": reasons,
        "verified_evidence_count": len(valid_refs),
    }
