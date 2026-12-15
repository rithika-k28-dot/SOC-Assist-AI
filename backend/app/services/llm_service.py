"""Ollama client for local LLM inference and embeddings."""
from __future__ import annotations

import json
from typing import Any

import httpx

from app.core.config import get_settings


class LLMUnavailable(Exception):
    pass


class OllamaClient:
    def __init__(self, base_url: str, model: str, embed_model: str, temperature: float = 0.1,
                 timeout: float | None = None, num_ctx: int = 4096, keep_alive: str = "10m") -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.embed_model = embed_model
        self.temperature = temperature
        self.num_ctx = num_ctx
        self.keep_alive = keep_alive
        self.timeout = timeout or float(get_settings().ollama_timeout_seconds)

    @classmethod
    def from_config(cls, cfg: dict[str, Any]) -> OllamaClient:
        return cls(cfg.get("ollama.base_url") or get_settings().ollama_base_url,
                   cfg.get("ollama.model") or get_settings().ollama_model,
                   cfg.get("ollama.embed_model") or get_settings().ollama_embed_model,
                   float(cfg.get("ollama.temperature") or 0.1),
                   num_ctx=int(cfg.get("ollama.num_ctx") or 4096),
                   keep_alive=str(cfg.get("ollama.keep_alive") or "10m"))

    def list_models(self) -> list[dict[str, Any]]:
        r = httpx.get(f"{self.base_url}/api/tags", timeout=5)
        r.raise_for_status()
        return [{"name": m["name"], "size": m.get("size"), "family": m.get("details", {}).get("family"),
                 "parameter_size": m.get("details", {}).get("parameter_size")}
                for m in r.json().get("models", [])]

    def health(self) -> dict[str, Any]:
        try:
            models = [m["name"] for m in self.list_models()]
        except Exception as exc:
            return {"status": "unavailable", "base_url": self.base_url, "error": str(exc)[:200]}

        def present(name: str) -> bool:
            return any(m == name or m.split(":")[0] == name.split(":")[0] and (":" not in name or m == name)
                       for m in models)

        return {
            "status": "connected", "base_url": self.base_url, "models": models,
            "model": self.model, "model_available": present(self.model),
            "embed_model": self.embed_model, "embed_model_available": present(self.embed_model),
        }

    def chat(self, messages: list[dict[str, str]], schema: dict[str, Any] | None = None,
             num_ctx: int | None = None) -> str:
        payload: dict[str, Any] = {
            "model": self.model, "messages": messages, "stream": False, "keep_alive": self.keep_alive,
            "options": {"temperature": self.temperature, "num_ctx": num_ctx or self.num_ctx},
        }
        if schema is not None:
            payload["format"] = schema
        try:
            r = httpx.post(f"{self.base_url}/api/chat", json=payload, timeout=self.timeout)
        except httpx.HTTPError as exc:
            raise LLMUnavailable(f"Ollama request failed: {exc}") from exc
        if r.status_code != 200:
            raise LLMUnavailable(f"Ollama returned HTTP {r.status_code}: {r.text[:200]}")
        return r.json().get("message", {}).get("content", "")

    def chat_json(self, messages: list[dict[str, str]], schema: dict[str, Any]) -> dict[str, Any]:
        content = self.chat(messages, schema=schema)
        try:
            return json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"LLM did not return valid JSON: {exc}") from exc

    def embed(self, texts: list[str]) -> list[list[float]]:
        try:
            r = httpx.post(f"{self.base_url}/api/embed", json={"model": self.embed_model, "input": texts, "keep_alive": self.keep_alive},
                           timeout=self.timeout)
        except httpx.HTTPError as exc:
            raise LLMUnavailable(f"Ollama embedding request failed: {exc}") from exc
        if r.status_code != 200:
            raise LLMUnavailable(f"Ollama embed returned HTTP {r.status_code}: {r.text[:200]}")
        return r.json()["embeddings"]
