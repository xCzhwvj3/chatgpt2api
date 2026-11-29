import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from services.account_service import AccountService
from services.openai_backend_api import (
    ImageStreamHardTimeoutError,
    OpenAIBackendAPI,
)
from services.protocol.conversation import (
    ConversationRequest,
    ImageOutput,
    _generate_single_image,
    is_upstream_403_error,
    stream_image_outputs,
    stream_text_deltas,
)
from utils.helper import UpstreamHTTPError


class Bootstrap403AndResilienceTests(unittest.TestCase):
    def test_backend_init_passes_upstream_true_for_session_kwargs(self) -> None:
        captured: dict = {}

        def fake_build_session_kwargs(**kwargs):
            captured.update(kwargs)
            return {"impersonate": kwargs.get("impersonate", "chrome110"), "verify": False, "proxy": "http://privoxy:8118"}

        fake_session = MagicMock()
        fake_session.headers = {}
        with (
            patch("services.openai_backend_api.account_service.get_account", return_value={}),
            patch("services.openai_backend_api.proxy_settings.build_session_kwargs", side_effect=fake_build_session_kwargs),
            patch("services.openai_backend_api.proxy_settings.get_profile", return_value=SimpleNamespace(reset_session_status_codes=(403,))),
            patch("services.openai_backend_api._checkout_session", return_value=(None, fake_session)),
        ):
            backend = OpenAIBackendAPI(access_token="tok-1")
            backend.close()

        self.assertTrue(captured.get("upstream"))

    def test_account_refresh_passes_upstream_true(self) -> None:
        captured: dict = {}

        def fake_build_session_kwargs(**kwargs):
            captured.update(kwargs)
            return {"impersonate": "chrome110", "verify": False, "proxy": "http://privoxy:8118"}

        fake_response = SimpleNamespace(
            status_code=200,
            text='{"access_token": "new-tok", "refresh_token": "new-rt"}',
            json=lambda: {"access_token": "new-tok", "refresh_token": "new-rt"},
        )
        fake_session = MagicMock()
        fake_session.post.return_value = fake_response

        svc = object.__new__(AccountService)
        with (
            patch("services.proxy_service.proxy_settings.build_session_kwargs", side_effect=fake_build_session_kwargs),
            patch("curl_cffi.requests.Session", return_value=fake_session),
        ):
            result = svc._request_access_token_refresh("old-rt", account={})

        self.assertTrue(captured.get("upstream"))
        self.assertEqual(result["access_token"], "new-tok")

    def test_clearance_headers_injected_and_aligns_default_ua(self) -> None:
        fake_session = MagicMock()
        fake_session.headers = {}
        clearance_profile = SimpleNamespace(
            reset_session_status_codes=(403,),
            clearance_enabled=True,
        )

        def fake_build_headers(headers=None, target_url="", account=None, upstream=True, **kwargs):
            out = dict(headers or {})
            out["Cookie"] = "cf_clearance=abc123"
            if not any(k.lower() == "user-agent" for k in out):
                out["User-Agent"] = "FlareSolverr-UA/152"
            return out

        with (
            patch("services.openai_backend_api.account_service.get_account", return_value={}),
            patch("services.openai_backend_api.proxy_settings.build_session_kwargs", return_value={"impersonate": "chrome110", "verify": False}),
            patch("services.openai_backend_api.proxy_settings.get_profile", return_value=clearance_profile),
            patch("services.openai_backend_api.proxy_settings.build_headers", side_effect=fake_build_headers),
            patch("services.openai_backend_api._checkout_session", return_value=(None, fake_session)),
        ):
            backend = OpenAIBackendAPI(access_token="tok-1")
            boot_headers = backend._bootstrap_headers()
            api_headers = backend._headers("/backend-api/conversation")
            backend.close()

        self.assertEqual(boot_headers["Cookie"], "cf_clearance=abc123")
        self.assertEqual(boot_headers["User-Agent"], "FlareSolverr-UA/152")
        self.assertEqual(api_headers["Cookie"], "cf_clearance=abc123")
        self.assertEqual(api_headers["User-Agent"], "FlareSolverr-UA/152")

    def test_bootstrap_403_resets_session_refreshes_clearance_and_retries(self) -> None:
        resp_403 = SimpleNamespace(status_code=403, text="<html>blocked</html>")
        resp_200 = SimpleNamespace(status_code=200, text="<html>ok</html>")

        session_1 = MagicMock()
        session_1.headers = {}
        session_1.get.return_value = resp_403

        session_2 = MagicMock()
        session_2.headers = {}
        session_2.get.return_value = resp_200

        clearance_profile = SimpleNamespace(
            reset_session_status_codes=(403,),
            clearance_enabled=True,
        )

        with (
            patch("services.openai_backend_api.account_service.get_account", return_value={}),
            patch("services.openai_backend_api.proxy_settings.build_session_kwargs", return_value={"impersonate": "chrome110", "verify": False}),
            patch("services.openai_backend_api.proxy_settings.get_profile", return_value=clearance_profile),
            patch("services.openai_backend_api.proxy_settings.build_headers", side_effect=lambda headers=None, **kw: dict(headers or {})),
            patch("services.openai_backend_api.proxy_settings.invalidate_clearance") as invalidate_mock,
            patch("services.openai_backend_api.proxy_settings.refresh_clearance") as refresh_mock,
            patch("services.openai_backend_api._checkout_session", side_effect=[(None, session_1), (None, session_2)]),
            patch("services.openai_backend_api._destroy_session") as destroy_mock,
            patch("services.openai_backend_api.parse_pow_resources", return_value=(["https://cdn.test/pow.js"], "build-1")),
            patch("services.openai_backend_api.time.sleep"),
        ):
            backend = OpenAIBackendAPI(access_token="tok-1")
            backend._bootstrap()
            backend.close()

        destroy_mock.assert_any_call(session_1)
        invalidate_mock.assert_called_once()
        refresh_mock.assert_called_once()
        self.assertEqual(backend.pow_script_sources, ["https://cdn.test/pow.js"])
        self.assertEqual(backend.pow_data_build, "build-1")

    def test_download_image_bytes_retries_transient_500_and_stops_on_404(self) -> None:
        resp_500 = SimpleNamespace(status_code=500, text="internal error", content=b"")
        resp_200 = SimpleNamespace(status_code=200, text="", content=b"png-bytes")
        resp_404 = SimpleNamespace(status_code=404, text="not found", content=b"")

        backend = object.__new__(OpenAIBackendAPI)
        backend.session = MagicMock()
        backend.session.get.side_effect = [resp_500, resp_200]

        with patch("services.openai_backend_api.time.sleep") as sleep_mock:
            images = backend.download_image_bytes(["https://files.test/a.png"])

        self.assertEqual(images, [b"png-bytes"])
        self.assertEqual(backend.session.get.call_count, 2)
        sleep_mock.assert_called_once()

        backend.session.get.reset_mock()
        backend.session.get.side_effect = [resp_404]
        with self.assertRaises(UpstreamHTTPError):
            backend.download_image_bytes(["https://files.test/missing.png"])
        self.assertEqual(backend.session.get.call_count, 1)

    def test_text_stream_retries_on_403_before_emitting_delta(self) -> None:
        fake_backend = MagicMock()
        fake_backend.access_token = "tok-text-1"
        fake_backend._closed = False
        fake_backend.session = MagicMock()
        fake_backend.request_deadline = None

        calls = {"n": 0}

        def fake_events(backend, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise UpstreamHTTPError("bootstrap", 403, "<html>blocked</html>")
            yield {"type": "conversation.delta", "delta": "hello"}

        with (
            patch("services.protocol.conversation.OpenAIBackendAPI", return_value=fake_backend),
            patch("services.protocol.conversation.conversation_events", side_effect=fake_events),
            patch("services.protocol.conversation.account_service.mark_text_used") as mark_used,
            patch("services.protocol.conversation._sleep_until_deadline"),
        ):
            deltas = list(stream_text_deltas(fake_backend, ConversationRequest(prompt="hi", model="auto")))

        self.assertEqual(deltas, ["hello"])
        self.assertEqual(calls["n"], 2)
        mark_used.assert_called_once_with("tok-text-1")

    def test_generate_single_image_retries_403_without_penalizing_account(self) -> None:
        calls = {"n": 0}

        def fake_stream_image_outputs(backend, request, index, total):
            calls["n"] += 1
            if calls["n"] == 1:
                raise UpstreamHTTPError("bootstrap", 403, "<html>blocked</html>")
            yield ImageOutput(
                kind="result",
                model=request.model,
                index=index,
                total=total,
                data=[{"url": "https://img.test/1.png"}],
                conversation_id="conv-1",
            )

        fake_backend = MagicMock()
        with (
            patch("services.protocol.conversation.account_service.get_available_access_token", return_value="tok-img-1"),
            patch("services.protocol.conversation.account_service.get_account", return_value={"email": "a@test.com"}),
            patch("services.protocol.conversation.account_service.has_ready_image_account", return_value=False),
            patch("services.protocol.conversation.account_service.mark_image_result") as mark_result,
            patch("services.protocol.conversation.OpenAIBackendAPI", return_value=fake_backend),
            patch("services.protocol.conversation.stream_image_outputs", side_effect=fake_stream_image_outputs),
            patch("services.protocol.conversation._sleep_until_deadline"),
        ):
            outputs = _generate_single_image(ConversationRequest(prompt="draw cat", model="gpt-image-2.6-flare"), 1, 1)

        self.assertEqual(calls["n"], 2)
        self.assertEqual(len(outputs), 1)
        first_call = mark_result.call_args_list[0]
        self.assertEqual(first_call.args[:2], ("tok-img-1", False))
        self.assertFalse(first_call.kwargs.get("penalize"))

    def test_hard_timeout_rescues_via_short_poll_when_only_conversation_id_known(self) -> None:
        backend = MagicMock()
        backend.image_request_deadline = None

        def failing_stream(backend_arg, **kwargs):
            yield {"type": "conversation.delta", "conversation_id": "conv-rescue-1", "text": ""}
            raise ImageStreamHardTimeoutError("图片生成流超时")

        backend.resolve_conversation_image_urls.return_value = ["https://img.test/rescued.png"]
        backend.download_image_bytes.return_value = [b"fake-png"]

        with (
            patch("services.protocol.conversation.conversation_events", side_effect=failing_stream),
            patch("services.protocol.conversation._remove_image_conversation_later"),
            patch(
                "services.protocol.conversation.format_image_result",
                return_value={"data": [{"b64_json": "ZmFrZS1wbmc="}]},
            ),
        ):
            outputs = list(
                stream_image_outputs(
                    backend,
                    ConversationRequest(prompt="draw", model="gpt-image-2.6-flare", response_format="b64_json"),
                    1,
                    1,
                )
            )

        result_outputs = [item for item in outputs if item.kind == "result"]
        self.assertEqual(len(result_outputs), 1)
        backend.resolve_conversation_image_urls.assert_called_once_with(
            "conv-rescue-1", [], [], poll=True,
        )

    def test_is_upstream_403_error(self) -> None:
        self.assertTrue(is_upstream_403_error(UpstreamHTTPError("bootstrap", 403, "blocked")))
        self.assertTrue(is_upstream_403_error(RuntimeError("bootstrap failed: status=403, body=html")))
        self.assertFalse(is_upstream_403_error(UpstreamHTTPError("bootstrap", 500, "err")))


if __name__ == "__main__":
    unittest.main()
