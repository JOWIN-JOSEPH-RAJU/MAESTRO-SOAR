# MAESTRO

**Multi-Agent Enhanced Security Threat Response Orchestration with Specialized LLMs and SLMs**

## Architecture & Project Structure
- `maestro/config.py` — Central paths, correlation defaults, `SAFE_IPS`, and pluggable LLM/SLM settings
- `maestro/ingestion/` — File replay injector, Apache Combined parser (preserves TLS/binary/empty/non-standard HTTP probes), OCSF 1.5.0 HTTP Activity mapper, schema + semantic validator, pluggable source registry, and pipeline runner
- `maestro/correlation/correlator.py` — Entity/time-window correlator grouping events into incident cases with behavioral features and pre-triage risk scores
- `maestro/memory/store.py` — SQLite Shared Incident Memory & Audit DB (`output/maestro.db`)
- `maestro/llm/providers.py` — Zero-dependency adapter for **Gemini**, **Groq**, **OpenAI**, **Ollama**, and built-in offline engine (`local_engine`)
- `maestro/rag/knowledge_base.py` + `knowledge/security_kb.json` — Local BM25 RAG retriever (MITRE ATT&CK, CWE, Security Policies, CACAO-style SOAR Playbooks) with retrieval-gap reporting
- `maestro/agents/slm_agents.py` — All **4 Specialist SLMs**:
  1. **Log Analysis** (structural/URI/HTTP anomaly analysis)
  2. **UEBA** (run-wide z-score behavioral baseline deviation)
  3. **CTI Analysis** (local STIX/IOC & scanner attribution + MITRE mapping)
  4. **Threat Classification** (multi-class probability-weighted attack classifier)
- `maestro/agents/orchestrator.py` — Synthesizes 4 SLM findings + RAG + Shared Memory into hypotheses and proposed response actions
- `maestro/policy/engine.py` — Deterministic Validation & Policy Controller (`POL-EVID-003`, `POL-SAFE-001`, `POL-AUTH-002`) with `revise → revalidate` loop
- `maestro/soar/executor.py` — Simulated SOAR response connectors (`block_ip`, `rate_limit_ip`, `isolate_endpoint`, `disable_account`, `alert_escalate`, `monitor`) with persistent `enforcement_state` and audit log
- `maestro/web/` — Zero-dependency HTTP API + single-page SOC Analyst Dashboard

## Quickstart
```bash
# 1. Ingest, normalize (OCSF 1.5.0), validate, and correlate logs
.venv/bin/python run_pipeline.py --input logs_ssb/access.log.4 --all-lines
.venv/bin/python run_pipeline.py --input logs_ssb/access.log.21 --all-lines --no-jsonl

# 2. Run all 4 SLMs + RAG + Orchestrator + Policy + SOAR execution
.venv/bin/python run_maestro.py --min-risk 40 --limit 40

# 3. Launch the SOC Analyst Web Dashboard
.venv/bin/python run_web.py
# Open http://127.0.0.1:8000
```

## Optional: Upgrade to Neural SLMs / LLM (Zero Code Changes)
Everything works offline right now using `local_engine`. Whenever you want real neural models:
- **Free Local on Mac M1 Air (Ollama):**
  ```bash
  brew install ollama && ollama pull qwen2.5:1.5b
  # MAESTRO auto-detects Ollama automatically!
  ```
- **API LLM (Gemini / Groq / OpenAI):**
  ```bash
  export GEMINI_API_KEY="your-key"   # or GROQ_API_KEY / OPENAI_API_KEY
  .venv/bin/python run_maestro.py --min-risk 40 --limit 40
  ```
