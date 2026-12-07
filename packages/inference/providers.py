"""Inference providers (deterministic default, CI mock, optional free endpoints)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import httpx

from packages.domain.config import TraceGuardSettings, get_settings


@dataclass(frozen=True)
class InferenceHealth:
    """Availability status of an InferenceProvider."""

    mode: str
    available: bool
    reason: str


@dataclass(frozen=True)
class InferenceResult:
    """Structured inference output or deterministic fallback indicator."""

    mode: str
    executed: bool
    raw_text: str = ""
    error: str = ""


class InferenceProvider(Protocol):
    """Protocol for pluggable semantic/model reasoning backends."""

    @property
    def mode(self) -> str: ...

    def check_health(self) -> InferenceHealth: ...

    def complete(self, prompt: str) -> InferenceResult: ...


class DeterministicOnlyProvider:
    """Default zero-GPU provider that executes zero LLM calls."""

    @property
    def mode(self) -> str:
        return "deterministic_only"

    def check_health(self) -> InferenceHealth:
        return InferenceHealth(
            mode=self.mode,
            available=True,
            reason="Deterministic-only mode active (zero LLM/GPU required)",
        )

    def complete(self, prompt: str) -> InferenceResult:
        return InferenceResult(
            mode=self.mode,
            executed=False,
            raw_text="",
            error="Model inference disabled in deterministic_only mode",
        )


class MockInferenceProvider:
    """Deterministic mock provider for unit/integration testing without network or GPU."""

    def __init__(self, canned_json: str = '{"verdict": "MOCK"}') -> None:
        self._canned_json = canned_json

    @property
    def mode(self) -> str:
        return "mock"

    def check_health(self) -> InferenceHealth:
        return InferenceHealth(mode=self.mode, available=True, reason="Mock provider active")

    def complete(self, prompt: str) -> InferenceResult:
        return InferenceResult(mode=self.mode, executed=True, raw_text=self._canned_json)


class OpenAICompatibleEndpointProvider:
    """Optional free local llama.cpp or external free GPU OpenAI-compatible HTTP provider."""

    def __init__(
        self,
        *,
        mode_name: str,
        base_url: str,
        model_name: str = "Qwen/Qwen3.5-4B",
    ) -> None:
        self._mode_name = mode_name
        self._base_url = base_url.rstrip("/")
        self._model_name = model_name

    @property
    def mode(self) -> str:
        return self._mode_name

    def check_health(self) -> InferenceHealth:
        if not self._base_url:
            return InferenceHealth(
                mode=self._mode_name,
                available=False,
                reason=f"No URL configured for {self._mode_name}",
            )
        try:
            resp = httpx.get(f"{self._base_url}/v1/models", timeout=3.0)
            if resp.status_code == 200:
                return InferenceHealth(
                    mode=self._mode_name,
                    available=True,
                    reason="Endpoint reachable",
                )
            return InferenceHealth(
                mode=self._mode_name,
                available=False,
                reason=f"Endpoint returned HTTP {resp.status_code}",
            )
        except httpx.HTTPError as exc:
            return InferenceHealth(
                mode=self._mode_name,
                available=False,
                reason=f"Endpoint unreachable ({exc.__class__.__name__})",
            )

    def complete(self, prompt: str) -> InferenceResult:
        health = self.check_health()
        if not health.available:
            return InferenceResult(mode=self._mode_name, executed=False, error=health.reason)
        try:
            resp = httpx.post(
                f"{self._base_url}/v1/chat/completions",
                json={
                    "model": self._model_name,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.0,
                    "max_tokens": 512,
                },
                timeout=30.0,
            )
            resp.raise_for_status()
            data = resp.json()
            text = data["choices"][0]["message"]["content"]
            return InferenceResult(mode=self._mode_name, executed=True, raw_text=str(text))
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            return InferenceResult(mode=self._mode_name, executed=False, error=str(exc))


def create_inference_provider(settings: TraceGuardSettings | None = None) -> InferenceProvider:
    """Instantiate configured InferenceProvider without assuming dedicated GPU."""
    cfg = settings or get_settings()
    if cfg.inference_mode == "mock":
        return MockInferenceProvider()
    if cfg.inference_mode == "local_llamacpp":
        return OpenAICompatibleEndpointProvider(
            mode_name="local_llamacpp",
            base_url=cfg.local_llamacpp_url,
        )
    if cfg.inference_mode == "external_openai_compatible":
        return OpenAICompatibleEndpointProvider(
            mode_name="external_openai_compatible",
            base_url=cfg.external_inference_url,
        )
    return DeterministicOnlyProvider()
