"""Simulated SOAR Response Execution & Audit Trail Layer (Fig 9)."""
from maestro.memory.store import IncidentMemoryStore, utc_now

ACTION_DESCRIPTIONS = {
    "block_ip": "Added firewall/WAF DROP rule for source IP",
    "rate_limit_ip": "Applied WAF rate-limit policy (10 req/min) for source IP",
    "isolate_endpoint": "Placed target host in EDR network quarantine VLAN",
    "disable_account": "Suspended account and revoked active sessions",
    "alert_escalate": "Created SOC Tier-2 escalation ticket",
    "monitor": "Logged case for passive telemetry monitoring",
}


def execute_soar_action(
    store: IncidentMemoryStore,
    case_id: str,
    action_type: str,
    target_type: str,
    target_value: str,
    executed_by: str = "maestro_auto",
    reason: str = "",
) -> dict:
    """Execute an authorized SOAR connector action and persist state + audit log."""
    if action_type not in ACTION_DESCRIPTIONS:
        status = "failed"
        message = f"Unsupported SOAR action '{action_type}'; escalated to analyst."
    else:
        status = "succeeded"
        message = f"{ACTION_DESCRIPTIONS[action_type]}: {target_value}"

    now = utc_now()
    cursor = store.conn.execute(
        """
        INSERT INTO soar_actions (
            case_id, action_type, target_type, target_value,
            status, outcome_message, executed_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (case_id, action_type, target_type, target_value, status, message, executed_by, now),
    )

    if status == "succeeded" and action_type in {
        "block_ip", "rate_limit_ip", "isolate_endpoint", "disable_account", "alert_escalate"
    }:
        store.conn.execute(
            """
            INSERT OR REPLACE INTO enforcement_state (
                entity_type, entity_value, action_type, status, case_id, reason, updated_at
            ) VALUES (?, ?, ?, 'active', ?, ?, ?)
            """,
            (target_type, target_value, action_type, case_id, reason or message, now),
        )

    case_status_map = {
        "block_ip": "contained",
        "rate_limit_ip": "mitigated",
        "isolate_endpoint": "isolated",
        "disable_account": "contained",
        "alert_escalate": "escalated",
        "monitor": "monitored",
    }
    new_case_status = "execution_failed" if status == "failed" else case_status_map.get(action_type, "reviewed")
    store.conn.execute(
        "UPDATE cases SET status = ?, updated_at = ? WHERE case_id = ?",
        (new_case_status, now, case_id),
    )
    store.commit()

    return {
        "action_id": cursor.lastrowid,
        "case_id": case_id,
        "action_type": action_type,
        "target_type": target_type,
        "target_value": target_value,
        "status": status,
        "outcome_message": message,
        "executed_by": executed_by,
        "case_status": new_case_status,
        "created_at": now,
    }
