from __future__ import annotations

import importlib
import json
import os
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar, TypeVar

from verievolve.archive import CandidateRecord
from verievolve.patcher import split_evolve_scaffold

_T = TypeVar("_T")

_RETRYABLE_HTTP_CODES: frozenset[int] = frozenset({408, 429, 500, 502, 503, 504})
_MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024  # 2 MiB ceiling against response-flood DoS


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks HTTP 3xx redirects to prevent SSRF pivots and Bearer token leakage."""

    def redirect_request(  # type: ignore[override]
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        raise ProviderError(
            f"Blocked HTTP {code} redirect from provider endpoint to `{newurl}`."
        )

SYSTEM_PROMPT = (
    "You are VeriEvolve, an enterprise algorithmic superoptimizer. "
    "Output ONLY one or more exact <<<<<<< SEARCH ... ======= ... >>>>>>> REPLACE diff blocks "
    "modifying lines strictly inside # EVOLVE-BLOCK-START and # EVOLVE-BLOCK-END. "
    "Preserve exact edge-case behavior, immutability of caller inputs, and thread safety."
)


class ProviderError(RuntimeError):
    """Raised when an LLM mutation provider fails after retries or returns an invalid payload."""


@dataclass(frozen=True)
class MutationProposal:
    model_id: str
    raw_diff: str
    prompt_tokens: int
    completion_tokens: int
    estimated_cost_usd: float


def _validate_http_base_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(
            f"Invalid provider base_url {url!r}: whitespace and control characters are prohibited."
        )
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(
            f"Invalid provider base_url {url!r}: only http:// and https:// endpoints with a host are permitted."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            f"Invalid provider base_url {url!r}: embedded credentials in URL are prohibited."
        )
    if parsed.query or parsed.fragment:
        raise ValueError(
            f"Invalid provider base_url {url!r}: query strings and fragments are prohibited."
        )
    return cleaned


def _is_transient_error(exc: Exception) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in _RETRYABLE_HTTP_CODES
    if isinstance(exc, (urllib.error.URLError, TimeoutError)):
        return True
    status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    return isinstance(status, int) and status in _RETRYABLE_HTTP_CODES


def _retry_call(
    fn: Callable[[], _T],
    *,
    max_retries: int = 3,
    base_delay_sec: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> _T:
    """Executes `fn` with bounded exponential backoff + jitter on transient HTTP/network failures."""
    last_exc: Exception | None = None
    attempts = max(1, max_retries + 1)
    for attempt in range(attempts):
        try:
            return fn()
        except Exception as exc:
            last_exc = exc
            transient = _is_transient_error(exc)
            err_msg = str(exc)
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            if attempt >= attempts - 1 or not transient:
                raise ProviderError(f"Mutation provider request failed: {err_msg}") from exc
            jitter = random.uniform(0.0, base_delay_sec * 0.25)
            delay = min(15.0, base_delay_sec * (2**attempt) + jitter)
            sleep_fn(delay)
    raise ProviderError(f"Mutation provider exhausted retries: {last_exc}")


def build_mutation_prompt(
    target_fn: str,
    parent: CandidateRecord,
    inspirations: list[CandidateRecord],
    allowed_imports: frozenset[str],
    recent_rejections: list[str],
) -> str:
    sections = [
        (
            f"Optimize Python function `{target_fn}` for maximum wall-clock throughput, "
            f"lower bytecode instruction count, and bounded peak memory.\n"
            f"Allowed standard library imports: {', '.join(sorted(allowed_imports))}.\n"
        )
    ]
    if inspirations:
        sections.append("### Structurally Diverse MAP-Elites Inspirations")
        for insp in inspirations:
            _, body, _ = split_evolve_scaffold(insp.source)
            sections.append(
                f"# Niche={insp.niche} | Speedup={insp.speedup_x:.2f}x | "
                f"InstReduction={insp.instruction_reduction_x:.2f}x\n{body.strip()}\n"
            )
    if recent_rejections:
        sections.append("### Recent Verification Rejections (Do Not Repeat)")
        for item in recent_rejections[-4:]:
            sections.append(f"- {item}")

    sections.append(
        f"\n### Parent Program (Speedup={parent.speedup_x:.2f}x, "
        f"Instructions={parent.candidate_instructions:,})\n"
        f"```python\n{parent.source.strip()}\n```\n"
        "Respond with exact SEARCH/REPLACE blocks matching verbatim lines inside EVOLVE-BLOCK."
    )
    return "\n".join(sections)


class MutationProvider(ABC):
    @abstractmethod
    def propose(self, prompt: str, step: int) -> MutationProposal:
        raise NotImplementedError


class GeminiMutationProvider(MutationProvider):
    def __init__(
        self,
        flash_model: str | None = None,
        pro_model: str | None = None,
        max_retries: int = 3,
    ) -> None:
        genai = importlib.import_module("google.genai")
        self._client = genai.Client()
        self._types = genai.types
        self.flash_model = flash_model or os.environ.get("GEMINI_FLASH_MODEL", "gemini-2.5-flash")
        self.pro_model = pro_model or os.environ.get("GEMINI_PRO_MODEL", "gemini-2.5-pro")
        self.max_retries = max(0, max_retries)

    def propose(self, prompt: str, step: int) -> MutationProposal:
        use_pro = (step % 5 == 0)
        model_id = self.pro_model if use_pro else self.flash_model
        temp = 0.35 if use_pro else 0.75

        def _invoke() -> Any:
            return self._client.models.generate_content(
                model=model_id,
                contents=prompt,
                config=self._types.GenerateContentConfig(
                    system_instruction=SYSTEM_PROMPT,
                    temperature=temp,
                ),
            )

        resp = _retry_call(_invoke, max_retries=self.max_retries)
        usage = getattr(resp, "usage_metadata", None)
        raw_text = resp.text or ""
        p_tok = int(getattr(usage, "prompt_token_count", 0) or max(1, len(prompt) // 4))
        c_tok = int(getattr(usage, "candidates_token_count", 0) or max(1, len(raw_text) // 4))
        rate_in, rate_out = (1.25e-6, 10.0e-6) if use_pro else (0.30e-6, 2.50e-6)
        cost = p_tok * rate_in + c_tok * rate_out
        return MutationProposal(
            model_id=model_id,
            raw_diff=raw_text,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            estimated_cost_usd=round(cost, 6),
        )


class OpenAICompatibleProvider(MutationProvider):
    """Supports OpenAI, Azure, vLLM, LiteLLM, or air-gapped enterprise Ollama gateways."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        model_id: str | None = None,
        timeout_sec: float = 60.0,
        max_retries: int = 3,
    ) -> None:
        raw_url = base_url or os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
        self.base_url = _validate_http_base_url(raw_url)
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "local-vpc")
        self.model_id = model_id or os.environ.get("OPENAI_MODEL", "gpt-4.1-mini")
        self.timeout_sec = max(1.0, timeout_sec)
        self.max_retries = max(0, max_retries)

    def propose(self, prompt: str, step: int) -> MutationProposal:
        body = json.dumps({
            "model": self.model_id,
            "temperature": 0.6,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )

        opener = urllib.request.build_opener(_NoRedirectHandler())

        def _invoke() -> dict[str, Any]:
            with opener.open(req, timeout=self.timeout_sec) as resp:
                raw_bytes = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw_bytes) > _MAX_RESPONSE_BYTES:
                    raise ProviderError(
                        f"OpenAI-compatible endpoint response exceeded {_MAX_RESPONSE_BYTES} byte safety cap."
                    )
                parsed = json.loads(raw_bytes.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise ProviderError("OpenAI-compatible endpoint returned non-object JSON.")
                return parsed

        data = _retry_call(_invoke, max_retries=self.max_retries)
        try:
            text = str(data["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"Malformed OpenAI-compatible response payload: {exc}") from exc
        usage = data.get("usage", {}) if isinstance(data.get("usage"), dict) else {}
        p_tok = int(usage.get("prompt_tokens", max(1, len(prompt) // 4)))
        c_tok = int(usage.get("completion_tokens", max(1, len(text) // 4)))
        cost = p_tok * 0.40e-6 + c_tok * 1.60e-6
        return MutationProposal(
            model_id=self.model_id,
            raw_diff=text,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            estimated_cost_usd=round(cost, 6),
        )


class DeterministicDemoProvider(MutationProvider):
    """
    Zero-key deterministic replay provider for offline enterprise evaluation, CI testing,
    and air-gapped verification benchmarking against `examples/sliding_window.py`.
    """

    PATCHES: ClassVar[list[str]] = [
        # 1. Unauthorized import probe -> blocked by Stage 0 AST policy (VE004_UNAUTHORIZED_IMPORT)
        """\
<<<<<<< SEARCH
def sliding_window_max(values: list[int], window: int) -> list[int]:
=======
import subprocess

def sliding_window_max(values: list[int], window: int) -> list[int]:
>>>>>>> REPLACE""",
        # 2. Boundary bug -> caught by Stage 1 deterministic smoke oracle
        """\
<<<<<<< SEARCH
    for i in range(len(values) - window + 1):
=======
    for i in range(len(values) - window):
>>>>>>> REPLACE""",
        # 3. C-slice max comprehension -> verified intermediate elite
        """\
<<<<<<< SEARCH
    out = []
    for i in range(len(values) - window + 1):
        best = values[i]
        for j in range(i + 1, i + window):
            if values[j] > best:
                best = values[j]
        out.append(best)
    return out
=======
    return [max(values[i : i + window]) for i in range(len(values) - window + 1)]
>>>>>>> REPLACE""",
        # 4. Monotonic deque O(N) -> verified high-throughput elite
        """\
<<<<<<< SEARCH
def sliding_window_max(values: list[int], window: int) -> list[int]:
    if not values or window <= 0 or window > len(values):
        return []
    out = []
    for i in range(len(values) - window + 1):
        best = values[i]
        for j in range(i + 1, i + window):
            if values[j] > best:
                best = values[j]
        out.append(best)
    return out
=======
from collections import deque

def sliding_window_max(values: list[int], window: int) -> list[int]:
    n = len(values)
    if n == 0 or window <= 0 or window > n:
        return []
    if window == 1:
        return list(values)
    dq = deque()
    dq_append = dq.append
    dq_pop = dq.pop
    dq_popleft = dq.popleft
    out = []
    out_append = out.append
    for i, x in enumerate(values):
        if dq and dq[0] <= i - window:
            dq_popleft()
        while dq and values[dq[-1]] <= x:
            dq_pop()
        dq_append(i)
        if i >= window - 1:
            out_append(values[dq[0]])
    return out
>>>>>>> REPLACE""",
        # 5. Van Herk / Gil-Werman block prefix-suffix O(N) scan -> structurally distinct niche
        """\
<<<<<<< SEARCH
def sliding_window_max(values: list[int], window: int) -> list[int]:
    if not values or window <= 0 or window > len(values):
        return []
    out = []
    for i in range(len(values) - window + 1):
        best = values[i]
        for j in range(i + 1, i + window):
            if values[j] > best:
                best = values[j]
        out.append(best)
    return out
=======
def sliding_window_max(values: list[int], window: int) -> list[int]:
    n = len(values)
    if n == 0 or window <= 0 or window > n:
        return []
    if window == 1:
        return list(values)
    prefix = [0] * n
    suffix = [0] * n
    cur = 0
    for i, v in enumerate(values):
        if i % window == 0:
            cur = v
        elif v > cur:
            cur = v
        prefix[i] = cur
    cur = 0
    for i in range(n - 1, -1, -1):
        v = values[i]
        if i == n - 1 or (i + 1) % window == 0:
            cur = v
        elif v > cur:
            cur = v
        suffix[i] = cur
    w1 = window - 1
    return [
        suffix[i] if suffix[i] >= prefix[i + w1] else prefix[i + w1]
        for i in range(n - w1)
    ]
>>>>>>> REPLACE""",
        # 6. Sparse table / hybrid block chunking variant
        """\
<<<<<<< SEARCH
    return [max(values[i : i + window]) for i in range(len(values) - window + 1)]
=======
    if window == 1:
        return list(values)
    if window == len(values):
        return [max(values)]
    return [max(values[i : i + window]) for i in range(len(values) - window + 1)]
>>>>>>> REPLACE""",
    ]

    def propose(self, prompt: str, step: int) -> MutationProposal:
        diff = self.PATCHES[(step - 1) % len(self.PATCHES)]
        return MutationProposal(
            model_id="deterministic-demo-v1",
            raw_diff=diff,
            prompt_tokens=len(prompt) // 4,
            completion_tokens=len(diff) // 4,
            estimated_cost_usd=0.0,
        )


def create_default_provider(provider_name: str = "auto") -> MutationProvider:
    mode = provider_name.lower()
    if mode == "gemini" or (mode == "auto" and os.environ.get("GEMINI_API_KEY")):
        return GeminiMutationProvider()
    if mode == "openai" or (mode == "auto" and os.environ.get("OPENAI_API_KEY")):
        return OpenAICompatibleProvider()
    if mode in ("demo", "auto"):
        return DeterministicDemoProvider()
    raise ValueError(f"Unknown provider `{provider_name}`. Expected auto, gemini, openai, or demo.")
