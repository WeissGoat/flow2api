"""Reference uploads share one browser slot on a single-worker deployment."""

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, PropertyMock, patch

from src.core.config import config
from src.services.generation_handler import GenerationHandler


class ReferenceQueueTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = SimpleNamespace(
            generate_image=AsyncMock(return_value=({"media": []}, None, {})),
        )
        self.handler = GenerationHandler(self.client, None, None, None, None, None)
        self.handler._update_request_log_progress = AsyncMock()
        self.token = SimpleNamespace(
            id=2, user_paygate_tier=None, at="test", image_concurrency=1,
        )

    async def run_request(self):
        with patch.object(
            type(config), "captcha_method", new_callable=PropertyMock, return_value="browser"
        ):
            async for _ in self.handler._handle_image_generation(
                self.token, "project", {"aspect_ratio": "landscape", "model_name": "BELUGA"},
                "test", [b"a", b"b", b"a", b"c"], False,
            ):
                pass

    async def test_sibling_uploads_never_compete_for_browser_slot(self):
        slot = asyncio.Lock()
        uploaded = []

        async def upload(at, data, *args, **kwargs):
            self.assertFalse(slot.locked(), "another reference is still uploading")
            async with slot:
                await asyncio.sleep(0)
                uploaded.append(data)
                return data.decode()

        self.client.upload_image = upload
        await self.run_request()
        self.client.generate_image.assert_awaited_once()
        inputs = self.client.generate_image.await_args.kwargs["image_inputs"]
        self.assertEqual([item["name"] for item in inputs], ["a", "b", "a", "c"])
        await self.run_request()
        self.assertEqual(uploaded, [b"a", b"b", b"c"])

    async def test_retry_reuses_completed_uploads(self):
        self.client.upload_image = AsyncMock(
            side_effect=["a", RuntimeError("upload interrupted"), "b", "c"]
        )
        with self.assertRaisesRegex(RuntimeError, "upload interrupted"):
            await self.run_request()
        self.client.generate_image.assert_not_awaited()
        await self.run_request()
        calls = self.client.upload_image.await_args_list
        self.assertEqual([c.args[1] for c in calls], [b"a", b"b", b"b", b"c"])
        self.client.generate_image.assert_awaited_once()

    def test_queue_timeout_does_not_disable_account(self):
        timeout = RuntimeError("Browser captcha queue wait timeout")
        self.assertFalse(self.handler._should_count_token_error(timeout))
        self.assertTrue(self.handler._should_count_token_error(RuntimeError("invalid credentials")))
