"""Central configuration for MAESTRO (paths, defaults, and LLM provider settings)."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

LOGS_DIR = BASE_DIR / "logs_ssb"
DATA_DIR = BASE_DIR / "data"
SCHEMA_DIR = BASE_DIR / "schema"
OUTPUT_DIR = BASE_DIR / "output"

DEFAULT_LOG_PATH = LOGS_DIR / "access.log.4"
DEFAULT_SCHEMA_PATH = SCHEMA_DIR / "http_activity_1.5.0.json"
DEFAULT_DB_PATH = OUTPUT_DIR / "maestro.db"

DEFAULT_INJECTION_MODE = "batch"
DEFAULT_DELAY_SECONDS = 0.0
DEFAULT_CORRELATION_WINDOW_SECONDS = 300  # 5-minute entity window

# Internal/loopback addresses that policy checks must never auto-block.
SAFE_IPS = frozenset({"::1", "127.0.0.1", "localhost"})

# Pluggable LLM provider config (used in later orchestration phase).
LLM_PROVIDER = os.getenv("MAESTRO_LLM_PROVIDER", "auto")  # auto | gemini | openai | groq | ollama
LLM_MODEL = os.getenv("MAESTRO_LLM_MODEL", "")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
