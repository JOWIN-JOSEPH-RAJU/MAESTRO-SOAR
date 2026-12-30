"""End-to-end MAESTRO analysis runner: 4 SLMs -> RAG -> Orchestrator -> Policy -> SOAR."""
import json

from maestro.agents.orchestrator import VALID_ACTIONS, orchestrate_case
from maestro.agents.slm_agents import compute_population_baseline, run_all_slms
from maestro.config import DEFAULT_DB_PATH
from maestro.llm.providers import LLMClient
from maestro.memory.store import IncidentMemoryStore, utc_now
from maestro.policy.engine import validate_and_authorize
from maestro.rag.knowledge_base import RAGKnowledgeBase
from maestro.soar.executor import execute_soar_action


def analyze_cases(
    db_path=DEFAULT_DB_PATH,
    run_id: str | None = None,
    min_risk: float = 25.0,
    limit: int = 50,
    include_internal_sample: bool = True,
) -> dict:
    """Run all 4 SLMs, RAG, Orchestrator, Policy Engine, and SOAR on selected cases."""
    llm = LLMClient()
    rag = RAGKnowledgeBase()

    summary = {
        "provider": llm.provider,
        "model": llm.model,
        "cases_analyzed": 0,
        "auto_executed": 0,
        "awaiting_approval": 0,
        "blocked_by_policy": 0,
        "actions_executed": {},
    }

    with IncidentMemoryStore(db_path) as store:
        if run_id is None:
            row = store.conn.execute(
                "SELECT run_id FROM runs WHERE status = 'completed' ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            if not row:
                return {**summary, "error": "No completed ingestion runs found in database."}
            run_id = row["run_id"]
        summary["run_id"] = run_id

        baseline = compute_population_baseline(store, run_id)
        cases = store.list_cases(run_id=run_id, min_risk=min_risk, limit=limit)

        if include_internal_sample:
            internal = store.conn.execute(
                "SELECT case_id FROM cases WHERE run_id = ? AND is_internal = 1 LIMIT 1",
                (run_id,),
            ).fetchone()
            if internal and not any(c["case_id"] == internal["case_id"] for c in cases):
                ctx = store.get_case_context(internal["case_id"])
                if ctx:
                    cases.append(ctx)

        for case in cases:
            # Clear prior auto-decisions when re-running analysis on the same case.
            cid = case["case_id"]
            store.conn.execute("DELETE FROM policy_checks WHERE case_id = ?", (cid,))
            store.conn.execute("DELETE FROM soar_actions WHERE case_id = ?", (cid,))
            store.conn.execute("DELETE FROM enforcement_state WHERE case_id = ?", (cid,))
            store.conn.commit()

            findings = run_all_slms(case, baseline, llm, store)
            decision = orchestrate_case(case, findings, rag, llm, store)
            policy = validate_and_authorize(case, decision, store)

            summary["cases_analyzed"] += 1
            verdict = policy["verdict"]
            if verdict == "execution_permitted":
                res = execute_soar_action(
                    store=store,
                    case_id=cid,
                    action_type=decision["proposed_action"],
                    target_type=decision["target_type"],
                    target_value=decision["target_value"],
                    executed_by="maestro_auto",
                    reason=decision["hypothesis"],
                )
                summary["auto_executed"] += 1
                act = res["action_type"]
                summary["actions_executed"][act] = summary["actions_executed"].get(act, 0) + 1
            elif verdict == "approval_required":
                store.conn.execute(
                    "UPDATE cases SET status = 'awaiting_approval', updated_at = ? WHERE case_id = ?",
                    (utc_now(), cid),
                )
                store.commit()
                summary["awaiting_approval"] += 1
            else:
                store.conn.execute(
                    "UPDATE cases SET status = 'blocked_by_policy', updated_at = ? WHERE case_id = ?",
                    (utc_now(), cid),
                )
                store.commit()
                summary["blocked_by_policy"] += 1

    return summary


def apply_analyst_decision(
    db_path=DEFAULT_DB_PATH,
    case_id: str = "",
    analyst_action: str = "approve",  # approve | reject | modify
    modified_action: str | None = None,
    modified_target_type: str | None = None,
    modified_target_value: str | None = None,
    notes: str = "",
) -> dict:
    """Handle SOC analyst Approve / Reject / Modify + Revalidate loop (Fig 8)."""
    with IncidentMemoryStore(db_path) as store:
        case = store.get_case_context(case_id)
        if not case:
            return {"error": f"Case '{case_id}' not found."}
        if not case["decisions"]:
            return {"error": f"Case '{case_id}' has no orchestrator decision yet."}

        latest_decision = dict(case["decisions"][-1])
        latest_decision["evidence_refs"] = json.loads(latest_decision.get("evidence_refs_json") or "[]")
        latest_policy = case["policy_checks"][-1] if case["policy_checks"] else None
        now = utc_now()

        if analyst_action == "reject":
            if latest_policy:
                store.conn.execute(
                    "UPDATE policy_checks SET analyst_action = 'reject', analyst_notes = ? WHERE id = ?",
                    (notes or "Rejected by SOC analyst", latest_policy["id"]),
                )
            store.conn.execute(
                "UPDATE cases SET status = 'rejected', updated_at = ? WHERE case_id = ?",
                (now, case_id),
            )
            store.commit()
            return {"status": "rejected", "case_id": case_id, "message": "Decision recorded and stopped."}

        if analyst_action == "approve":
            if latest_policy:
                store.conn.execute(
                    "UPDATE policy_checks SET analyst_action = 'approve', analyst_notes = ? WHERE id = ?",
                    (notes or "Approved by SOC analyst", latest_policy["id"]),
                )
            soar = execute_soar_action(
                store=store,
                case_id=case_id,
                action_type=latest_decision["proposed_action"],
                target_type=latest_decision["target_type"] or "ip",
                target_value=latest_decision["target_value"] or case["src_ip"],
                executed_by="soc_analyst_approved",
                reason=notes or latest_decision["hypothesis"],
            )
            return {"status": "approved", "case_id": case_id, "soar_action": soar}

        if analyst_action == "modify":
            if not modified_action or modified_action not in VALID_ACTIONS:
                return {"error": f"Invalid modified_action. Choose from: {sorted(VALID_ACTIONS)}"}
            target_type = modified_target_type or latest_decision["target_type"] or "ip"
            target_value = modified_target_value or latest_decision["target_value"] or case["src_ip"]

            revised = {
                "decision_id": latest_decision["id"],
                "proposed_action": modified_action,
                "target_type": target_type,
                "target_value": target_value,
                "confidence": max(float(latest_decision["confidence"]), 0.90),
                "evidence_refs": latest_decision["evidence_refs"],
            }
            if latest_policy:
                store.conn.execute(
                    """
                    UPDATE policy_checks
                    SET analyst_action = 'modify', analyst_notes = ?, revised_action_json = ?
                    WHERE id = ?
                    """,
                    (notes or "Modified and revalidated by SOC analyst", json.dumps(revised), latest_policy["id"]),
                )

            # Revalidate modified action through deterministic policy engine (POL-SAFE-001 etc.)
            recheck = validate_and_authorize(case, revised, store)
            if recheck["verdict"] == "blocked":
                store.conn.execute(
                    "UPDATE cases SET status = 'blocked_by_policy', updated_at = ? WHERE case_id = ?",
                    (now, case_id),
                )
                store.commit()
                return {
                    "status": "blocked_by_policy",
                    "case_id": case_id,
                    "policy_recheck": recheck,
                    "message": "Modified action was blocked by policy during revalidation.",
                }

            soar = execute_soar_action(
                store=store,
                case_id=case_id,
                action_type=modified_action,
                target_type=target_type,
                target_value=target_value,
                executed_by="soc_analyst_modified",
                reason=notes or f"Analyst modified action to {modified_action}",
            )
            return {
                "status": "modified_and_executed",
                "case_id": case_id,
                "policy_recheck": recheck,
                "soar_action": soar,
            }

        return {"error": f"Unknown analyst_action '{analyst_action}'."}
