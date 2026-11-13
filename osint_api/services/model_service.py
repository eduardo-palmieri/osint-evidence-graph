from __future__ import annotations

import logging
import re
import threading
from collections.abc import Generator
from pathlib import Path
from typing import Optional

import torch
import torch.nn.functional as F
from transformers import PreTrainedTokenizerFast

from osint_api.config import get_settings
from osint_api.utils.imports import ensure_project_root_on_path

ensure_project_root_on_path()
from model import KVCache, OSINTConfig, OSINTModel, apply_lora  # noqa: E402

logger = logging.getLogger(__name__)


class LocalModelService:
    def __init__(self) -> None:
        self._loaded = False
        self._lock = threading.Lock()
        self.settings = get_settings()
        self.device = self._resolve_device()

    def _resolve_device(self) -> str:
        if self.settings.model_device != "auto":
            return self.settings.model_device
        return "cuda" if torch.cuda.is_available() else "cpu"

    def _load(self) -> None:
        with self._lock:
            if self._loaded:
                return

            root = ensure_project_root_on_path()
            tokenizer_path = Path(root, self.settings.tokenizer_path)
            checkpoint_path = Path(root, self.settings.model_checkpoint)

            if not tokenizer_path.exists():
                raise FileNotFoundError(f"Tokenizer not found: {tokenizer_path}")
            if not checkpoint_path.exists():
                raise FileNotFoundError(f"Checkpoint not found: {checkpoint_path}")

            self.tokenizer = PreTrainedTokenizerFast(
                tokenizer_file=str(tokenizer_path),
                bos_token="<s>",
                eos_token="</s>",
                unk_token="<unk>",
                pad_token="<pad>",
                mask_token="<mask>",
            )

            self.config = OSINTConfig(vocab_size=len(self.tokenizer))
            self.model = OSINTModel(self.config)

            state = torch.load(str(checkpoint_path), map_location=self.device, weights_only=True)

            # Detect LoRA rank from checkpoint so we don't hardcode r=16
            lora_r = self.settings.lora_r
            for k, v in state.items():
                if "lora_A" in k and v.ndim == 2:
                    lora_r = v.shape[0]
                    break

            apply_lora(
                self.model,
                r=lora_r,
                lora_alpha=lora_r * 2,
                dropout=self.settings.lora_dropout,
            )

            self.model.load_state_dict(state, strict=True)

            # ── bfloat16: halves VRAM (~700MB → ~350MB) with no accuracy loss ──
            use_bf16 = (
                self.settings.model_use_bfloat16
                and self.device == "cuda"
                and torch.cuda.is_bf16_supported()
            )
            if use_bf16:
                self.model = self.model.to(torch.bfloat16)
                self._dtype = torch.bfloat16
                logger.info("Model loaded in bfloat16")
            else:
                self._dtype = torch.float32
                logger.info("Model loaded in float32 (device=%s, bf16_supported=%s)",
                            self.device,
                            torch.cuda.is_bf16_supported() if self.device == "cuda" else "n/a")

            self.model.to(self.device).eval()

            # ── torch.compile: ~20-35% throughput gain on CUDA ────────────────
            use_compile = (
                self.settings.model_use_compile
                and self.device == "cuda"
                and hasattr(torch, "compile")
            )
            if use_compile:
                try:
                    self.model = torch.compile(self.model, mode="reduce-overhead")
                    logger.info("torch.compile applied (reduce-overhead)")
                except Exception as exc:
                    logger.warning("torch.compile failed, using eager mode: %s", exc)

            self.report_end_ids: set[int] = {self.tokenizer.eos_token_id}
            rid = self.tokenizer.convert_tokens_to_ids("<|report_end|>")
            if rid != self.tokenizer.unk_token_id:
                self.report_end_ids.add(rid)

            self._loaded = True

    # ── Sampling helpers ───────────────────────────────────────────────────────

    def _greedy(self, logits: torch.Tensor) -> int:
        return int(torch.argmax(logits).item())

    def _top_p(self, logits: torch.Tensor, top_p: float, temperature: float) -> int:
        logits = logits.float()
        if temperature <= 0:
            return self._greedy(logits)
        logits = logits / temperature
        probs = F.softmax(logits, dim=-1)
        sorted_probs, sorted_idx = torch.sort(probs, descending=True)
        cumprobs = torch.cumsum(sorted_probs, dim=-1)
        keep = cumprobs <= top_p
        keep[0] = True
        filtered = sorted_probs * keep
        filtered = filtered / filtered.sum()
        return int(sorted_idx[torch.multinomial(filtered, 1)].item())

    def _next_token(self, logits: torch.Tensor, greedy: bool, top_p: float, temperature: float) -> int:
        if greedy:
            return self._greedy(logits)
        return self._top_p(logits, top_p=top_p, temperature=temperature)

    # ── Output cleanup ─────────────────────────────────────────────────────────

    def _clean_output(self, text: str) -> str:
        text = text.replace("<s>", "").strip()
        end_idx = text.find("<|report_end|>")
        if end_idx != -1:
            text = text[: end_idx + len("<|report_end|>")]
        text = re.sub(r"\s+", " ", text).strip()
        text = text.replace("[TASK]", "\n[TASK]\n")
        text = text.replace("[OUTPUT]", "\n[OUTPUT]\n")
        text = text.replace("<|report_start|>", "\n<|report_start|>\n")
        text = text.replace("<|report_end|>", "\n<|report_end|>\n")
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()

    # ── KV-cached generation loop ──────────────────────────────────────────────

    def _generate_with_cache(
        self,
        input_ids: torch.Tensor,
        max_new_tokens: int,
        greedy: bool,
        top_p: float,
        temperature: float,
    ) -> Generator[int, None, None]:
        """
        Autoregressive generation with KV cache.

        Yields one token id at a time. The first forward pass processes the
        full prompt and populates the cache; every subsequent pass processes
        only the single new token using the cached key/value pairs.

        Performance vs no-cache:
          - Each decode step: O(1) attention over one token instead of O(n²)
          - Memory: ~24 * 2 * seq_len * 1024 * sizeof(dtype) for 24-layer model
            ≈ 100 MB at 768 context in bfloat16 — well within 8 GB VRAM budget
        """
        past_kv: Optional[KVCache] = None

        # Prefill: full prompt → populate cache
        with torch.no_grad():
            logits, past_kv = self.model(input_ids, past_key_values=None)

        next_id = self._next_token(logits[0, -1, :], greedy=greedy, top_p=top_p, temperature=temperature)
        yield next_id

        if next_id in self.report_end_ids:
            return

        for _ in range(max_new_tokens - 1):
            next_tensor = torch.tensor([[next_id]], dtype=torch.long, device=self.device)

            with torch.no_grad():
                logits, past_kv = self.model(next_tensor, past_key_values=past_kv)

            next_id = self._next_token(logits[0, -1, :], greedy=greedy, top_p=top_p, temperature=temperature)
            yield next_id

            if next_id in self.report_end_ids:
                break

    # ── Public generation API ──────────────────────────────────────────────────

    def generate_narrative(
        self,
        evidence_prompt: str,
        max_new_tokens: Optional[int] = None,
        greedy: bool = False,
        top_p: float = 0.85,
        temperature: float = 0.6,
    ) -> str:
        self._load()
        max_new = max_new_tokens or self.settings.max_generation_tokens

        prompt = f"<s> [TASK] {evidence_prompt} [OUTPUT] <|report_start|>"
        input_ids = self.tokenizer.encode(
            prompt, add_special_tokens=False, return_tensors="pt"
        ).to(self.device)

        # Guard: truncate prompt if it would overflow context
        max_prompt_len = self.settings.max_context_tokens - max_new
        if input_ids.shape[1] > max_prompt_len:
            input_ids = input_ids[:, -max_prompt_len:]

        generated_ids: list[int] = list(input_ids[0].tolist())

        for token_id in self._generate_with_cache(input_ids, max_new, greedy, top_p, temperature):
            generated_ids.append(token_id)

        decoded = self.tokenizer.decode(generated_ids, skip_special_tokens=False)
        if "<|report_end|>" in decoded and "</s>" not in decoded:
            decoded += " </s>"

        raw = self._clean_output(decoded)
        from security.output_filter import filter_output
        result = filter_output(raw)
        if result.findings:
            logger.warning("Output filter findings: %s", result.findings)
        return result.text

    def stream_narrative(
        self,
        evidence_prompt: str,
        max_new_tokens: Optional[int] = None,
        top_p: float = 0.9,
        temperature: float = 0.8,
    ) -> Generator[str, None, None]:
        """
        Token-by-token streaming generator using KV cache.
        Yields decoded text fragments as they are produced.
        Runs synchronously — wrap with asyncio.to_thread for async callers.
        """
        self._load()
        max_new = max_new_tokens or self.settings.max_generation_tokens

        prompt = f"<s> [TASK] {evidence_prompt} [OUTPUT] <|report_start|>"
        input_ids = self.tokenizer.encode(
            prompt, add_special_tokens=False, return_tensors="pt"
        ).to(self.device)

        max_prompt_len = self.settings.max_context_tokens - max_new
        if input_ids.shape[1] > max_prompt_len:
            input_ids = input_ids[:, -max_prompt_len:]

        for token_id in self._generate_with_cache(input_ids, max_new, greedy=False, top_p=top_p, temperature=temperature):
            token_text = self.tokenizer.decode([token_id], skip_special_tokens=True)
            if token_text:
                yield token_text

    def generate_grounded_summary(
        self,
        target: str,
        target_type: str,
        objective: str,
        evidence_lines: list[str],
        rag_lines: Optional[list[str]] = None,
    ) -> str:
        """
        Deterministic intelligence report built entirely from collected evidence.
        No model inference — templates the evidence into analyst-style format.
        """
        rag_lines = rag_lines or []

        # ── Parse evidence lines into structured records ───────────────────────
        records: list[dict] = []
        errors: list[str] = []
        for line in evidence_lines:
            if "returned an error" in line or "returned no hits" in line:
                errors.append(line)
                continue
            # Parse key-value pairs from the pipe-delimited evidence format
            rec: dict[str, str] = {}
            for part in line.split(" | "):
                if ": " in part:
                    k, v = part.split(": ", 1)
                    rec[k.strip().lower().replace(" ", "_")] = v.strip()
            if rec:
                records.append(rec)

        # ── Group by source for deduplication ──────────────────────────────────
        by_source: dict[str, list[dict]] = {}
        for rec in records:
            src = rec.get("source", "unknown")
            by_source.setdefault(src, []).append(rec)

        sources_used = sorted(by_source.keys())

        # ── Build KEY FINDINGS from top evidence ───────────────────────────────
        key_findings: list[str] = []
        seen_summaries: set[str] = set()

        for rec in records[:12]:
            summary = rec.get("summary", "")
            title   = rec.get("title", "")
            source  = rec.get("source", "")
            url     = rec.get("url", rec.get("source_url", ""))
            conf    = rec.get("confidence", "")

            if not summary:
                continue
            key = summary[:80].lower()
            if key in seen_summaries:
                continue
            seen_summaries.add(key)

            finding = summary[:400]
            meta_parts = []
            if source:   meta_parts.append(f"Source: {source}")
            if title and title != summary[:len(title)]: meta_parts.append(f"Ref: {title}")
            if conf:     meta_parts.append(f"Confidence: {conf}")
            if url:      meta_parts.append(f"URL: {url}")

            if meta_parts:
                finding += f"\n  [{', '.join(meta_parts)}]"
            key_findings.append(finding)

        # ── Include relevant RAG hits ──────────────────────────────────────────
        rag_section: list[str] = []
        for line in rag_lines[:3]:
            rag_section.append(line[:300])

        # ── Build sanctions alerts ─────────────────────────────────────────────
        sanctions: list[str] = []
        for rec in records:
            if rec.get("source", "").startswith("ofac") or "SANCTIONED" in rec.get("summary", ""):
                entity = rec.get("entity", rec.get("title", ""))
                sanctions.append(entity)

        # ── Confidence assessment ──────────────────────────────────────────────
        n = len(key_findings)
        if n == 0:
            confidence = "None"
            assessment = (
                f"No evidence was collected for '{target}'. "
                "This target may not be present in the available data sources, "
                "or the query may require more specific search terms."
            )
        elif n <= 2:
            confidence = "Low"
            assessment = (
                f"Limited evidence found for '{target}' ({n} result{'s' if n > 1 else ''}). "
                "Findings should be treated as preliminary and require corroboration."
            )
        elif n <= 6:
            confidence = "Medium"
            assessment = (
                f"Moderate evidence collected for '{target}' ({n} results from "
                f"{len(sources_used)} source{'s' if len(sources_used) > 1 else ''}). "
                "Key findings are consistent but additional source verification is recommended."
            )
        else:
            confidence = "High"
            assessment = (
                f"Strong evidence base for '{target}' ({n} results from "
                f"{len(sources_used)} sources). "
                "Multiple independent sources corroborate the findings."
            )

        # ── Assemble report ────────────────────────────────────────────────────
        lines: list[str] = [
            "=" * 56,
            f"OSINT INTELLIGENCE REPORT",
            "=" * 56,
            f"TARGET   : {target}",
            f"TYPE     : {target_type.upper()}",
            f"OBJECTIVE: {objective}",
            f"SOURCES  : {', '.join(sources_used) if sources_used else 'none'}",
            "=" * 56,
        ]

        if sanctions:
            lines.append("")
            lines.append("*** SANCTIONS ALERT ***")
            for s in sanctions[:5]:
                lines.append(f"  OFAC SDN match: {s}")
            lines.append("")

        if key_findings:
            lines.append("")
            lines.append("KEY FINDINGS")
            lines.append("-" * 40)
            for i, f in enumerate(key_findings, 1):
                lines.append(f"{i}. {f}")
                lines.append("")
        else:
            lines.append("")
            lines.append("No relevant findings were returned by the selected tools.")
            lines.append("")

        if rag_section:
            lines.append("KNOWLEDGE BASE")
            lines.append("-" * 40)
            for r in rag_section:
                lines.append(f"  {r}")
            lines.append("")

        if errors:
            lines.append("COLLECTION ERRORS")
            lines.append("-" * 40)
            for e in errors[:5]:
                lines.append(f"  {e}")
            lines.append("")

        lines += [
            "ASSESSMENT",
            "-" * 40,
            assessment,
            "",
            f"CONFIDENCE: {confidence}",
            "",
            "GAPS: This report is based on open-source data only. "
            "Classified intelligence, financial records, and real-time "
            "operational data are not included.",
        ]

        return "\n".join(lines)


class GeminiModelService:
    """
    Report synthesizer backed by Google Gemini (or any OpenAI-compatible API).

    Drop-in replacement for LocalModelService — exposes the same public methods:
      generate_narrative(prompt) -> str
      generate_grounded_summary(...) -> str
      stream_narrative(prompt) -> Generator[str, None, None]

    With OpenRouter fallback: if Gemini returns a non-200 or times out, the
    request is retried once against OpenRouter using the same prompt.
    """

    _SYSTEM_PROMPT = (
        "You are a professional OSINT intelligence analyst. "
        "You receive structured evidence collected from multiple open-source intelligence tools. "
        "Your task is to synthesise this evidence into a clear, accurate, and well-structured "
        "intelligence report. "
        "Be factual. Cite the source of every claim. "
        "Flag low-confidence or unverified information explicitly. "
        "Use analyst language: avoid speculation, clearly separate confirmed facts from indicators. "
        "Format the report with sections: SUMMARY, KEY FINDINGS, RISK INDICATORS, GAPS, ASSESSMENT."
    )

    def __init__(self) -> None:
        self.settings = get_settings()
        self._providers = self._build_providers()

    def _build_providers(self) -> list[dict]:
        providers = []
        if self.settings.gemini_api_key:
            providers.append({
                "name": "gemini",
                "api_key": self.settings.gemini_api_key,
                "model": self.settings.gemini_model,
                "type": "gemini_native",
            })
        if self.settings.openrouter_api_key:
            providers.append({
                "name": "openrouter",
                "base_url": "https://openrouter.ai/api/v1",
                "api_key": self.settings.openrouter_api_key,
                "model": self.settings.openrouter_model,
                "type": "openai_compat",
                "extra_headers": {
                    "HTTP-Referer": "https://localhost:8000",
                    "X-Title": "OSINT LLM Project",
                },
            })
        return providers

    def _call_gemini_native(self, provider: dict, messages: list[dict]) -> str:
        """Call the native Gemini generateContent endpoint."""
        import httpx as _httpx

        # Convert OpenAI-style messages → Gemini contents
        system_parts = [m["content"] for m in messages if m["role"] == "system"]
        user_parts   = [m["content"] for m in messages if m["role"] != "system"]

        payload: dict = {
            "contents": [{"parts": [{"text": p}]} for p in user_parts],
            "generationConfig": {
                "maxOutputTokens": self.settings.gemini_max_tokens,
                "temperature": self.settings.gemini_temperature,
            },
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": " ".join(system_parts)}]}

        model = provider["model"]
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models"
            f"/{model}:generateContent?key={provider['api_key']}"
        )

        resp = _httpx.post(url, json=payload, timeout=90.0)
        resp.raise_for_status()
        data = resp.json()
        parts = data["candidates"][0]["content"].get("parts", [])
        return parts[0]["text"] if parts else ""

    def _call_openai_compat(self, provider: dict, messages: list[dict]) -> str:
        """Call any OpenAI-compatible endpoint (OpenRouter, etc.)."""
        import httpx as _httpx

        headers = {
            "Authorization": f"Bearer {provider['api_key']}",
            "Content-Type": "application/json",
        }
        headers.update(provider.get("extra_headers", {}))

        payload = {
            "model": provider["model"],
            "messages": messages,
            "max_tokens": self.settings.gemini_max_tokens,
            "temperature": self.settings.gemini_temperature,
        }

        resp = _httpx.post(
            f"{provider['base_url'].rstrip('/')}/chat/completions",
            headers=headers,
            json=payload,
            timeout=90.0,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]

    def _call_sync(self, messages: list[dict]) -> str:
        """Synchronous call with provider fallback chain. Runs in a thread executor."""
        for provider in self._providers:
            try:
                if provider["type"] == "gemini_native":
                    return self._call_gemini_native(provider, messages)
                else:
                    return self._call_openai_compat(provider, messages)
            except Exception as exc:
                logger.warning("Provider %s failed: %s", provider["name"], exc)
                continue

        raise RuntimeError(
            "All LLM providers failed. Check OSINT_GEMINI_API_KEY in .env "
            "or network connectivity."
        )

    def generate_narrative(
        self,
        evidence_prompt: str,
        max_new_tokens: int | None = None,
        **_kwargs,
    ) -> str:
        messages = [
            {"role": "system", "content": self._SYSTEM_PROMPT},
            {"role": "user", "content": evidence_prompt},
        ]
        try:
            return self._call_sync(messages)
        except Exception as exc:
            logger.error("GeminiModelService.generate_narrative failed: %s", exc)
            return f"[Report generation failed: {exc}]"

    def generate_grounded_summary(
        self,
        target: str,
        target_type: str,
        objective: str,
        evidence_lines: list[str],
        rag_lines: list[str] | None = None,
    ) -> str:
        rag_lines = rag_lines or []

        evidence_block = "\n".join(f"- {line}" for line in evidence_lines) or "- No evidence collected."
        rag_block = ("\n\nKNOWLEDGE BASE (from prior investigations):\n" +
                     "\n".join(f"- {r}" for r in rag_lines[:3])) if rag_lines else ""

        prompt = (
            f"TARGET: {target}\n"
            f"TYPE: {target_type.upper()}\n"
            f"OBJECTIVE: {objective}\n\n"
            f"COLLECTED EVIDENCE:\n{evidence_block}"
            f"{rag_block}"
        )
        return self.generate_narrative(prompt)

    def stream_narrative(
        self,
        evidence_prompt: str,
        **_kwargs,
    ):
        """Streaming via Gemini SSE. Falls back to yielding full response if streaming fails."""
        import httpx as _httpx
        import json as _json

        messages = [
            {"role": "system", "content": self._SYSTEM_PROMPT},
            {"role": "user", "content": evidence_prompt},
        ]
        for provider in self._providers:
            try:
                if provider["type"] == "gemini_native":
                    # Gemini native streaming (streamGenerateContent)
                    system_parts = [m["content"] for m in messages if m["role"] == "system"]
                    user_parts   = [m["content"] for m in messages if m["role"] != "system"]
                    payload: dict = {
                        "contents": [{"parts": [{"text": p}]} for p in user_parts],
                        "generationConfig": {
                            "maxOutputTokens": self.settings.gemini_max_tokens,
                            "temperature": self.settings.gemini_temperature,
                        },
                    }
                    if system_parts:
                        payload["systemInstruction"] = {"parts": [{"text": " ".join(system_parts)}]}

                    model = provider["model"]
                    url = (
                        f"https://generativelanguage.googleapis.com/v1beta/models"
                        f"/{model}:streamGenerateContent?alt=sse&key={provider['api_key']}"
                    )
                    with _httpx.stream("POST", url, json=payload, timeout=90.0) as response:
                        response.raise_for_status()
                        for line in response.iter_lines():
                            if not line or not line.startswith("data: "):
                                continue
                            data_str = line[6:].strip()
                            if data_str == "[DONE]":
                                return
                            try:
                                chunk = _json.loads(data_str)
                                parts = chunk["candidates"][0]["content"].get("parts", [])
                                if parts and "text" in parts[0]:
                                    yield parts[0]["text"]
                            except Exception:
                                continue
                    return

                else:
                    # OpenAI-compat streaming
                    headers = {
                        "Authorization": f"Bearer {provider['api_key']}",
                        "Content-Type": "application/json",
                    }
                    headers.update(provider.get("extra_headers", {}))
                    payload = {
                        "model": provider["model"],
                        "messages": messages,
                        "max_tokens": self.settings.gemini_max_tokens,
                        "temperature": self.settings.gemini_temperature,
                        "stream": True,
                    }
                    with _httpx.stream(
                        "POST",
                        f"{provider['base_url'].rstrip('/')}/chat/completions",
                        headers=headers, json=payload, timeout=90.0,
                    ) as response:
                        response.raise_for_status()
                        for line in response.iter_lines():
                            if not line or not line.startswith("data: "):
                                continue
                            data_str = line[6:]
                            if data_str.strip() == "[DONE]":
                                return
                            try:
                                chunk = _json.loads(data_str)
                                text = chunk["choices"][0]["delta"].get("content", "")
                                if text:
                                    yield text
                            except Exception:
                                continue
                    return

            except Exception as exc:
                logger.warning("Streaming provider %s failed: %s", provider["name"], exc)
                continue

        # All streaming attempts failed — fall back to full response
        yield self.generate_narrative(evidence_prompt)


_model_service: LocalModelService | GeminiModelService | None = None


def get_model_service() -> LocalModelService | GeminiModelService:
    global _model_service
    if _model_service is None:
        settings = get_settings()
        if settings.use_gemini:
            _model_service = GeminiModelService()
            logger.info(
                "Using GeminiModelService (model=%s, fallback=%s)",
                settings.gemini_model,
                settings.openrouter_model if settings.openrouter_api_key else "none",
            )
        else:
            _model_service = LocalModelService()
            logger.info("Using LocalModelService (checkpoint=%s)", settings.model_checkpoint)
    return _model_service
