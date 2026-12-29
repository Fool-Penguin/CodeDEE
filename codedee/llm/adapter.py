"""Local-only LLM Adapter supporting Ollama and LM Studio (FR-LLM-03 / T-22).

Privacy & reliability guarantees:
  - NFR-PRIV-01: Hard-blocks any non-localhost URL (`LocalOnlyViolationError`).
  - NFR-EXT-02: Switching between Ollama and LM Studio is a single config field.
  - NFR-PERF-02: Supports cooperative cancellation via `threading.Event`.
  - NFR-REL-02: `check_health()` never crashes when the local LLM server is offline.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass

ALLOWED_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
DEFAULT_URLS = {
    "ollama": "http://localhost:11434",
    "lmstudio": "http://localhost:1234",
}
DEFAULT_MODEL = "qwen2.5-coder:7b"


class LocalOnlyViolationError(ValueError):
    """Raised when a configured LLM endpoint points outside localhost (NFR-PRIV-01)."""


class LLMOfflineError(ConnectionError):
    """Raised when the configured local LLM server is unreachable."""


class LLMCancelledError(RuntimeError):
    """Raised when an in-flight LLM request is cancelled by the user."""


def validate_local_url(url: str) -> str:
    """Validate that `url` targets localhost/loopback only; raise LocalOnlyViolationError otherwise."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise LocalOnlyViolationError(
            f"Invalid LLM URL scheme '{parsed.scheme}'; only local http/https URLs are permitted."
        )
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_LOCAL_HOSTS:
        raise LocalOnlyViolationError(
            f"Blocked non-local LLM host '{host}'. CodeDEE enforces 100% local execution "
            f"(allowed hosts: {', '.join(sorted(ALLOWED_LOCAL_HOSTS))})."
        )
    return url.rstrip("/")


@dataclass(frozen=True)
class LLMConfig:
    provider: str = "ollama"  # "ollama" | "lmstudio"
    base_url: str | None = None
    model: str = DEFAULT_MODEL
    num_ctx: int = 8192
    temperature: float = 0.1
    top_p: float = 0.9
    timeout_seconds: float = 120.0

    def resolved_url(self) -> str:
        provider = self.provider.lower().strip()
        if provider not in DEFAULT_URLS:
            raise ValueError(f"Unsupported LLM provider '{self.provider}'. Use 'ollama' or 'lmstudio'.")
        raw_url = self.base_url or DEFAULT_URLS[provider]
        return validate_local_url(raw_url)


@dataclass(frozen=True)
class HealthStatus:
    online: bool
    provider: str
    base_url: str
    models: tuple[str, ...] = ()
    error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class LLMResponse:
    content: str
    model: str
    provider: str
    latency_ms: float


class LocalLLMAdapter:
    """Unified client for local Ollama and LM Studio servers (stdlib HTTP, zero cloud calls)."""

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or LLMConfig()
        self.provider = self.config.provider.lower().strip()
        self.base_url = self.config.resolved_url()

    def check_health(self, timeout: float = 2.5) -> HealthStatus:
        """Check whether the local LLM server is online and list loaded models."""
        url = (
            f"{self.base_url}/api/tags"
            if self.provider == "ollama"
            else f"{self.base_url}/v1/models"
        )
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
            if self.provider == "ollama":
                models = tuple(m.get("name", "") for m in payload.get("models", []) if m.get("name"))
            else:
                models = tuple(m.get("id", "") for m in payload.get("data", []) if m.get("id"))
            return HealthStatus(
                online=True,
                provider=self.provider,
                base_url=self.base_url,
                models=models,
            )
        except Exception as exc:  # noqa: BLE001 — never crash on offline server
            return HealthStatus(
                online=False,
                provider=self.provider,
                base_url=self.base_url,
                models=(),
                error=str(exc),
            )

    def chat(
        self,
        system_prompt: str,
        user_prompt: str,
        cancel_event: threading.Event | None = None,
    ) -> LLMResponse:
        """Send a chat completion request to the local LLM server."""
        if cancel_event is not None and cancel_event.is_set():
            raise LLMCancelledError("LLM request cancelled before dispatch.")

        # Re-validate URL at call time so NFR-PRIV-01 can never be bypassed
        base = validate_local_url(self.base_url)

        if self.provider == "ollama":
            url = f"{base}/api/chat"
            body = {
                "model": self.config.model,
                "stream": False,
                "format": "json",
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "options": {
                    "num_ctx": self.config.num_ctx,
                    "temperature": self.config.temperature,
                    "top_p": self.config.top_p,
                },
            }
        else:
            url = f"{base}/v1/chat/completions"
            body = {
                "model": self.config.model,
                "stream": False,
                "temperature": self.config.temperature,
                "top_p": self.config.top_p,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }

        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                if cancel_event is not None and cancel_event.is_set():
                    raise LLMCancelledError("LLM request cancelled while awaiting response.")
                raw = json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:200]
            hint = (
                f" (try `ollama pull {self.config.model}`)"
                if self.provider == "ollama" and exc.code == 404
                else ""
            )
            raise LLMOfflineError(
                f"Local LLM server ({self.provider} at {self.base_url}) returned HTTP {exc.code}{hint}: {detail}"
            ) from exc
        except urllib.error.URLError as exc:
            raise LLMOfflineError(
                f"Local LLM server ({self.provider} at {self.base_url}) is unreachable: {exc.reason}"
            ) from exc
        except TimeoutError as exc:
            raise LLMOfflineError(
                f"Local LLM server ({self.provider} at {self.base_url}) timed out."
            ) from exc

        latency_ms = (time.perf_counter() - t0) * 1000.0
        if self.provider == "ollama":
            content = str(raw.get("message", {}).get("content", ""))
        else:
            choices = raw.get("choices") or []
            content = str(choices[0].get("message", {}).get("content", "")) if choices else ""

        return LLMResponse(
            content=content,
            model=self.config.model,
            provider=self.provider,
            latency_ms=round(latency_ms, 1),
        )
