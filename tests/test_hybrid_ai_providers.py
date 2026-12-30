"""Hybrid AI provider abstraction + safety invariants."""
from __future__ import annotations

import os
import unittest
from unittest import mock

from resolver.architecture import (
    DEFAULT_AI_ADVISORY_DEADLINE_SECONDS,
    WOL_IDLE_SLA_SECONDS,
    AnthropicCloudProvider,
    DeterministicAiProvider,
    GeminiCloudProvider,
    NullAiProvider,
    OllamaLocalProvider,
    OpenAICloudProvider,
    OpenAICompatLocalProvider,
    VllmLocalProvider,
    ai_advisory_deadline_seconds,
    assert_not_synthetic_production_evidence,
    build_cloud_provider,
    build_local_provider,
    classify_provider_error,
    normalize_provider_response,
    provider_allows_transport,
    provider_matrix,
    validate_ai_config_block,
    wrap_transport,
)


class HybridAiProviderTests(unittest.TestCase):
    def test_provider_matrix_lists_required_kinds(self):
        matrix = provider_matrix()
        self.assertEqual(matrix["schema"], 1)
        for kind in ("openai_compat", "ollama", "vllm", "null", "deterministic"):
            self.assertIn(kind, matrix["local_providers"])
        for kind in ("openai", "anthropic", "gemini"):
            self.assertIn(kind, matrix["cloud_providers"])
        for mode in ("local_first", "local_only", "cloud_first", "cloud_only", "hybrid", "offline"):
            self.assertIn(mode, matrix["modes"])
        self.assertEqual(matrix["wol_idle_sla_seconds"], 1800)
        self.assertEqual(matrix["ai_advisory_deadline_seconds_default"], 1800)
        self.assertEqual(matrix["incident_memory_rag"], "concept_vocabulary_sqlite")

    def test_build_local_and_cloud_providers(self):
        self.assertIsInstance(build_local_provider("openai_compat"), OpenAICompatLocalProvider)
        self.assertIsInstance(build_local_provider("ollama"), OllamaLocalProvider)
        self.assertIsInstance(build_local_provider("vllm"), VllmLocalProvider)
        self.assertIsInstance(build_local_provider("null"), NullAiProvider)
        self.assertIsInstance(build_local_provider("deterministic"), DeterministicAiProvider)
        self.assertIsInstance(build_cloud_provider("openai"), OpenAICloudProvider)
        self.assertFalse(provider_allows_transport("null"))
        self.assertTrue(provider_allows_transport("ollama"))
        self.assertIsInstance(build_cloud_provider("anthropic"), AnthropicCloudProvider)
        self.assertIsInstance(build_cloud_provider("gemini"), GeminiCloudProvider)
        with self.assertRaises(ValueError):
            build_local_provider("anthropic")

    def test_provider_response_and_error_contracts(self):
        response = normalize_provider_response({"output_text":"ok","usage":{"input_tokens":2,"output_tokens":3},"id":"req-1"}, provider="openai")
        self.assertEqual((response.text,response.input_tokens,response.output_tokens), ("ok",2,3))
        self.assertEqual(classify_provider_error(429, retry_after="4")["kind"], "rate_limited")
        self.assertFalse(classify_provider_error(401)["retryable"])

    def test_wrap_transport_rejects_null(self):
        with self.assertRaises(ValueError):
            wrap_transport("local", "null", lambda _p: "x")
        wrapped = wrap_transport("local", "ollama", lambda prompt: f"ok:{prompt[:8]}")
        self.assertEqual(wrapped.invoke("sanitized-prompt"), "ok:sanitize")
        self.assertEqual(wrapped.transport_kind, "openai_compat_chat_completions")
        with self.assertRaises(TypeError):
            wrapped.invoke(None)  # type: ignore[arg-type]

    def test_recommendations_always_require_safety(self):
        for builder in (
            lambda: build_local_provider("ollama"),
            lambda: build_cloud_provider("openai"),
            lambda: build_local_provider("deterministic"),
        ):
            rec = builder().recommend({"id": "i1"})
            self.assertTrue(rec.requires_safety_validation)
            assert_not_synthetic_production_evidence(rec)

    def test_hermetic_stubs_never_fabricate_actions(self):
        """R5: provider recommend stubs stay honest — unavailable, no fake actions."""
        cases = (
            (build_local_provider("openai_compat"), "local_inference_unavailable"),
            (build_cloud_provider("openai"), "cloud_inference_deferred"),
            (build_local_provider("null"), "ai_disabled"),
            (build_local_provider("deterministic"), "ai_disabled"),
        )
        for provider, summary in cases:
            with self.subTest(provider=provider.kind, summary=summary):
                rec = provider.recommend({"id": "stub-1"}, knowledge={"related": []})
                self.assertEqual(rec.summary, summary)
                self.assertEqual(rec.actions, ())
                self.assertEqual(rec.confidence, 0.0)
                self.assertEqual(rec.evidence_class, "hermetic")
                self.assertTrue(rec.requires_safety_validation)
                self.assertIs(rec.metadata.get("available"), False)
                self.assertIs(rec.metadata.get("stub"), True)
                assert_not_synthetic_production_evidence(rec)

    def test_advisory_deadline_and_config_validation(self):
        self.assertEqual(ai_advisory_deadline_seconds(None), DEFAULT_AI_ADVISORY_DEADLINE_SECONDS)
        self.assertEqual(WOL_IDLE_SLA_SECONDS, 1800)
        with mock.patch.dict(os.environ, {"INFRAOPS_AI_ADVISORY_DEADLINE_SECONDS": "900"}, clear=False):
            self.assertEqual(ai_advisory_deadline_seconds(None), 900)
        self.assertEqual(
            ai_advisory_deadline_seconds({"ai": {"advisory_deadline_seconds": 1200}}),
            1200,
        )
        self.assertEqual(validate_ai_config_block(None), [])
        self.assertEqual(
            validate_ai_config_block(
                {
                    "mode": "hybrid",
                    "local_provider": "vllm",
                    "cloud_provider": "openai",
                    "advisory_deadline_seconds": 1800,
                    "wol_idle_seconds": 1800,
                    "recommendations_authorize_mutation": False,
                }
            ),
            [],
        )
        errors = validate_ai_config_block(
            {"mode": "bogus", "recommendations_authorize_mutation": True}
        )
        self.assertTrue(any("ai_mode_invalid" in e for e in errors))
        self.assertIn("ai_must_not_authorize_mutation", errors)


if __name__ == "__main__":
    unittest.main()
