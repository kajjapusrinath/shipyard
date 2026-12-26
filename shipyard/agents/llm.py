"""LiteLLM structured-output client configured strictly via `config/models.yaml`."""

from __future__ import annotations

import json
import re
import time
from typing import Any, TypeVar

from pydantic import BaseModel

from shipyard.config import ModelsConfig, RoleModelConfig
from shipyard.models import TraceStep
from shipyard.policy.output_filter import mask_secrets

T = TypeVar("T", bound=BaseModel)

JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)


def _extract_json_object(raw: str) -> str:
    stripped = raw.strip()
    m = JSON_FENCE_RE.search(stripped)
    if m:
        return m.group(1).strip()
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end != -1 and end > start:
        return stripped[start : end + 1]
    return stripped


class LLMClient:
    """Thin provider-agnostic wrapper around LiteLLM returning validated Pydantic models."""

    def __init__(self, models_config: ModelsConfig) -> None:
        self.models_config = models_config

    def role_config(self, role: str) -> RoleModelConfig:
        return self.models_config.get(role)

    def complete_structured(
        self,
        role: str,
        system_prompt: str,
        user_prompt: str,
        schema: type[T],
    ) -> tuple[T, TraceStep]:
        """Call the configured LiteLLM model and parse output into `schema`."""
        import litellm  # imported lazily so offline tests don't require live provider init

        cfg = self.role_config(role)
        schema_json = json.dumps(schema.model_json_schema(), indent=2)
        enriched_system = (
            f"{system_prompt}\n\n"
            "Return ONLY a single valid JSON object matching this JSON Schema "
            f"(no markdown prose outside the JSON):\n{schema_json}"
        )

        start = time.perf_counter()
        candidates = [cfg.model, *cfg.fallback_models]
        response = None
        used_model = cfg.model
        last_exc: Exception | None = None
        for model_name in candidates:
            for attempt in range(2):
                try:
                    response = litellm.completion(
                        model=model_name,
                        messages=[
                            {"role": "system", "content": enriched_system},
                            {"role": "user", "content": user_prompt},
                        ],
                        temperature=cfg.temperature,
                        max_tokens=cfg.max_tokens,
                        timeout=cfg.timeout_seconds,
                        response_format={"type": "json_object"},
                    )
                    used_model = model_name
                    break
                except Exception as exc:
                    last_exc = exc
                    msg = str(exc).lower()
                    transient = any(
                        tok in msg
                        for tok in ("503", "unavailable", "overloaded", "rate limit", "429", "high demand")
                    )
                    if transient and attempt == 0:
                        time.sleep(1.5)
                        continue
                    break
            if response is not None:
                break
        if response is None:
            raise last_exc or RuntimeError(f"All configured models failed for role '{role}'")
        latency_ms = (time.perf_counter() - start) * 1000.0

        content: str = response.choices[0].message.content or "{}"
        parsed_dict: dict[str, Any] = json.loads(_extract_json_object(content))
        parsed = schema.model_validate(parsed_dict)

        usage = getattr(response, "usage", None)
        prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
        total_tokens = int(getattr(usage, "total_tokens", prompt_tokens + completion_tokens) or 0)

        trace = TraceStep(
            node=role,
            model=used_model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            latency_ms=round(latency_ms, 2),
            output_summary=mask_secrets(f"Structured output validated as {schema.__name__}"),
        )
        return parsed, trace
