"""Zero-dependency HTTP adapter for Gemini, Groq, OpenAI, Ollama, and local fallback."""
from dataclasses import dataclass
import json
import os
import time
import urllib.error
import urllib.request

from maestro.config import (
    GEMINI_API_KEY,
    GROQ_API_KEY,
    LLM_MODEL,
    LLM_PROVIDER,
    OLLAMA_BASE_URL,
    OPENAI_API_KEY,
)


@dataclass(frozen=True)
class LLMResponse:
    text: str
    provider: str
    model: str
    latency_ms: float
    used_fallback: bool = False


def _http_json(url: str, payload: dict, headers: dict, timeout: int = 30) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _ollama_available(base_url: str) -> list[str]:
    try:
        req = urllib.request.Request(f"{base_url.rstrip('/')}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return [m.get("name", "") for m in body.get("models", []) if m.get("name")]
    except Exception:
        return []


class LLMClient:
    """Unified JSON-oriented completion client with automatic provider detection.

    Priority when provider == 'auto':
      1. Gemini (GEMINI_API_KEY)
      2. Groq   (GROQ_API_KEY)
      3. OpenAI (OPENAI_API_KEY)
      4. Ollama (local server running on OLLAMA_BASE_URL)
      5. None   (caller runs transparent local deterministic/statistical engine)
    """

    def __init__(self, provider: str | None = None, model: str | None = None):
        requested = (provider or os.getenv("MAESTRO_LLM_PROVIDER", LLM_PROVIDER)).lower()
        self.model_override = model or os.getenv("MAESTRO_LLM_MODEL", LLM_MODEL)
        self.provider = self._resolve_provider(requested)
        self.model = self._resolve_model(self.provider)

    def _resolve_provider(self, requested: str) -> str:
        gemini_key = os.getenv("GEMINI_API_KEY", GEMINI_API_KEY)
        groq_key = os.getenv("GROQ_API_KEY", GROQ_API_KEY)
        openai_key = os.getenv("OPENAI_API_KEY", OPENAI_API_KEY)
        ollama_url = os.getenv("OLLAMA_BASE_URL", OLLAMA_BASE_URL)

        if requested != "auto":
            return requested
        if gemini_key:
            return "gemini"
        if groq_key:
            return "groq"
        if openai_key:
            return "openai"
        if _ollama_available(ollama_url):
            return "ollama"
        return "local_engine"

    def _resolve_model(self, provider: str) -> str:
        if self.model_override:
            return self.model_override
        defaults = {
            "gemini": "gemini-2.0-flash",
            "groq": "llama-3.1-8b-instant",
            "openai": "gpt-4o-mini",
            "ollama": "qwen2.5:1.5b",
            "local_engine": "maestro-hybrid-local-v1",
        }
        if provider == "ollama":
            models = _ollama_available(os.getenv("OLLAMA_BASE_URL", OLLAMA_BASE_URL))
            if models:
                return models[0]
        return defaults.get(provider, "maestro-hybrid-local-v1")

    @property
    def is_neural(self) -> bool:
        return self.provider in {"gemini", "groq", "openai", "ollama"}

    def generate_json(self, system_prompt: str, user_prompt: str) -> LLMResponse | None:
        """Call the active neural provider expecting JSON output.

        Returns None when running on 'local_engine' or if the remote/local call fails,
        allowing callers to fall back gracefully without crashing the pipeline.
        """
        if not self.is_neural:
            return None

        t0 = time.perf_counter()
        try:
            if self.provider == "gemini":
                key = os.getenv("GEMINI_API_KEY", GEMINI_API_KEY)
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{self.model}:generateContent?key={key}"
                )
                payload = {
                    "systemInstruction": {"parts": [{"text": system_prompt}]},
                    "contents": [{"parts": [{"text": user_prompt}]}],
                    "generationConfig": {
                        "temperature": 0.1,
                        "responseMimeType": "application/json",
                    },
                }
                data = _http_json(url, payload, {})
                text = data["candidates"][0]["content"]["parts"][0]["text"]
            elif self.provider == "groq":
                key = os.getenv("GROQ_API_KEY", GROQ_API_KEY)
                url = "https://api.groq.com/openai/v1/chat/completions"
                payload = {
                    "model": self.model,
                    "temperature": 0.1,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                }
                data = _http_json(url, payload, {"Authorization": f"Bearer {key}"})
                text = data["choices"][0]["message"]["content"]
            elif self.provider == "openai":
                key = os.getenv("OPENAI_API_KEY", OPENAI_API_KEY)
                url = "https://api.openai.com/v1/chat/completions"
                payload = {
                    "model": self.model,
                    "temperature": 0.1,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                }
                data = _http_json(url, payload, {"Authorization": f"Bearer {key}"})
                text = data["choices"][0]["message"]["content"]
            elif self.provider == "ollama":
                base = os.getenv("OLLAMA_BASE_URL", OLLAMA_BASE_URL).rstrip("/")
                payload = {
                    "model": self.model,
                    "stream": False,
                    "format": "json",
                    "options": {"temperature": 0.1},
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                }
                data = _http_json(f"{base}/api/chat", payload, {}, timeout=60)
                text = data["message"]["content"]
            else:
                return None

            latency = (time.perf_counter() - t0) * 1000.0
            return LLMResponse(
                text=text,
                provider=self.provider,
                model=self.model,
                latency_ms=round(latency, 2),
                used_fallback=False,
            )
        except Exception:
            return None
