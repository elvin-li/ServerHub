"""Assistant LLM path: the real ollama_svc.chat caps, and which model is picked.

Every other assistant test stubs ``hub.ollama_svc.chat`` whole, so nothing
checked that the assistant's own request passes ``normalize_chat_messages``.
The daemon HTTP call (``ollama_svc._api``) is stubbed here instead, so the
real validation runs and no request leaves the process.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from hub import assistant_svc, ollama_svc  # noqa: E402


def _busy_snapshot(n_problems: int = 8) -> dict:
    return {
        "load": "3.10 / 2.90 / 2.70",
        "cpu_load_pct": 38.0,
        "mem_used_pct": 91,
        "mem_total_gb": 64.0,
        "disk_root_pct": 88,
        "disk_root": "440/500 GB",
        "uptime": "12 days",
        "engine_up": False,
        "counts": {"ok": 20, "warn": 3, "down": 5, "stopped": 1},
        "problems": [
            {
                "name": f"com.example.service-number-{i:02d}",
                "state": "down",
                "detail": ("health probe failed: connection refused on 127.0.0.1:80%02d " % i).ljust(80, "x")[:80],
            }
            for i in range(n_problems)
        ],
        "ollama": {"reachable": True, "resident": ["qwen3:4b"]},
        "ups": {"source": "battery", "percent": 61, "charging": False},
    }


class SystemPromptFitsTheChatCap(unittest.TestCase):
    """A host with many problems built a system prompt over the 2000-char
    per-message cap, so ``ollama_svc.chat`` refused it (prompt_too_long),
    ``_run_llm`` swallowed that and every turn fell back to the template —
    exactly when several services are down and the brief matters most."""

    def _run(self, snapshot):
        sent = {}

        def fake_api(path, payload=None, timeout=None):
            sent["path"] = path
            sent["payload"] = payload
            return {"message": {"role": "assistant", "content": "LLM BRIEF"}, "model": "qwen3:4b"}

        status = {"reachable": True, "resident": [{"name": "qwen3:4b"}], "models": []}
        with mock.patch.object(ollama_svc, "status", return_value=status), \
                mock.patch.object(ollama_svc, "_api", side_effect=fake_api):
            out = assistant_svc._run_llm("what is wrong?", "en", snapshot, [])
        return out, sent

    def test_busy_host_still_reaches_the_model(self):
        snap = _busy_snapshot()
        self.assertGreater(
            len(assistant_svc._system_prompt(snap, "en")), ollama_svc.MAX_PROMPT_CHARS,
            "fixture must exceed the per-message cap to exercise the bug",
        )
        out, sent = self._run(snap)
        self.assertEqual(out.get("text"), "LLM BRIEF")
        system = sent["payload"]["messages"][0]
        self.assertEqual(system["role"], "system")
        self.assertLessEqual(len(system["content"]), ollama_svc.MAX_PROMPT_CHARS)
        # The first problems survive the trim; the counts are untouched.
        self.assertIn("service-number-00", system["content"])
        self.assertIn('"down":5', system["content"])

    def test_small_snapshot_prompt_is_unchanged(self):
        snap = _busy_snapshot(1)
        out, sent = self._run(snap)
        self.assertEqual(out.get("text"), "LLM BRIEF")
        self.assertEqual(
            sent["payload"]["messages"][0]["content"],
            assistant_svc._system_prompt(snap, "en"),
        )


class PickModelSkipsEmbeddingOnly(unittest.TestCase):
    """An embedding-only model cannot answer /api/chat; picking it made every
    turn fall back to the template while a chat model was installed."""

    def _pick(self, status):
        with mock.patch.object(ollama_svc, "status", return_value=status):
            return assistant_svc._pick_model()

    def test_resident_embedding_model_is_skipped(self):
        status = {
            "reachable": True,
            "resident": [{"name": "nomic-embed-text:latest"}],
            "models": [
                {"name": "nomic-embed-text:latest", "capabilities": ["embedding"]},
                {"name": "qwen3:4b", "capabilities": ["completion", "tools", "thinking"]},
            ],
        }
        self.assertEqual(self._pick(status), "qwen3:4b")

    def test_first_installed_embedding_model_is_skipped(self):
        status = {
            "reachable": True,
            "resident": [],
            "models": [
                {"name": "bge-m3:latest", "capabilities": ["embedding"]},
                {"name": "llama3.2:3b", "capabilities": ["completion"]},
            ],
        }
        self.assertEqual(self._pick(status), "llama3.2:3b")

    def test_unknown_capabilities_still_count_as_chat(self):
        status = {
            "reachable": True,
            "resident": [{"name": "old:7b"}],
            "models": [{"name": "old:7b", "capabilities": []}],
        }
        self.assertEqual(self._pick(status), "old:7b")

    def test_only_embedding_models_means_no_llm(self):
        status = {
            "reachable": True,
            "resident": [],
            "models": [{"name": "bge-m3:latest", "capabilities": ["embedding"]}],
        }
        self.assertIsNone(self._pick(status))


if __name__ == "__main__":
    unittest.main()
