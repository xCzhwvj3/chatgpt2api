from __future__ import annotations

import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

os.environ.setdefault("CHATGPT2API_AUTH_KEY", "test-auth")

from services.account_service import AccountService
from services.openai_backend_api import InvalidAccessTokenError
from services.protocol.conversation import (
    ConversationRequest,
    is_token_invalid_error,
    stream_text_deltas,
)
from services.storage.json_storage import JSONStorageBackend
from utils.helper import UpstreamHTTPError


def _make_jwt(exp: int, sub: str = "user-test") -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"exp": exp, "sub": sub}).encode()).decode().rstrip("=")
    return f"{header}.{payload}.sig"


class TokenInvalidErrorDetectionTests(unittest.TestCase):
    def test_detects_401_and_token_expired_without_false_positives(self) -> None:
        expired_exc = UpstreamHTTPError(
            "chat_requirements_prepare",
            401,
            {
                "error": {
                    "message": "Provided authentication token is expired. Please try signing in again.",
                    "type": "invalid_request_error",
                    "code": "token_expired",
                }
            },
        )
        self.assertTrue(is_token_invalid_error(expired_exc))
        self.assertTrue(is_token_invalid_error(str(expired_exc)))

        generic_401 = UpstreamHTTPError("backend-api/conversation", 401, {"error": "unauthorized"})
        self.assertTrue(is_token_invalid_error(generic_401))

        self.assertTrue(is_token_invalid_error(InvalidAccessTokenError("token invalidated")))
        self.assertTrue(is_token_invalid_error("token_revoked"))
        self.assertTrue(is_token_invalid_error("token_invalidated"))

        # 500 错误里即使正文顺带出现 status=401 字样也不应误判为 401 token 失效
        unrelated_500 = UpstreamHTTPError("conversation", 500, {"message": "downstream status=401 ignored"})
        self.assertFalse(is_token_invalid_error(unrelated_500))
        self.assertFalse(is_token_invalid_error(UpstreamHTTPError("bootstrap", 403, "blocked")))
        self.assertFalse(is_token_invalid_error("upstream timeout"))


class StreamTextTokenExpiredRetryTests(unittest.TestCase):
    def test_stream_text_deltas_marks_relogin_and_retries_on_401_token_expired(self) -> None:
        calls: list[str] = []

        def fake_conversation_events(backend, **_kwargs):
            calls.append(backend.access_token)
            if backend.access_token == "tok-expired":
                raise UpstreamHTTPError(
                    "chat_requirements_prepare",
                    401,
                    {
                        "error": {
                            "message": "Provided authentication token is expired. Please try signing in again.",
                            "code": "token_expired",
                        }
                    },
                )
            yield {"type": "conversation.delta", "delta": "recovered ok"}

        fake_backend = SimpleNamespace(access_token="tok-expired", close=lambda: None)

        with (
            patch("services.protocol.conversation.conversation_events", side_effect=fake_conversation_events),
            patch(
                "services.protocol.conversation.OpenAIBackendAPI",
                side_effect=lambda access_token: SimpleNamespace(access_token=access_token, close=lambda: None),
            ),
            patch("services.protocol.conversation.account_service.mark_account_needs_relogin") as mock_relogin,
            patch("services.protocol.conversation.account_service.get_text_access_token", return_value="tok-healthy"),
            patch("services.protocol.conversation.account_service.mark_text_used") as mock_used,
            patch("services.protocol.conversation.account_service.mark_text_failed") as mock_failed,
        ):
            chunks = list(stream_text_deltas(fake_backend, ConversationRequest(prompt="hi", model="auto")))

        self.assertEqual(chunks, ["recovered ok"])
        self.assertEqual(calls, ["tok-expired", "tok-healthy"])
        mock_relogin.assert_called_once()
        self.assertEqual(mock_relogin.call_args.args[0], "tok-expired")
        mock_used.assert_called_once_with("tok-healthy")
        mock_failed.assert_not_called()

    def test_stream_text_deltas_marks_text_failed_on_non_401_non_403_error(self) -> None:
        fake_backend = SimpleNamespace(access_token="tok-broken", close=lambda: None)

        with (
            patch(
                "services.protocol.conversation.conversation_events",
                side_effect=RuntimeError("upstream returned empty response"),
            ),
            patch("services.protocol.conversation.account_service.mark_text_failed") as mock_failed,
        ):
            with self.assertRaises(RuntimeError):
                list(stream_text_deltas(fake_backend, ConversationRequest(prompt="hi", model="auto")))

        mock_failed.assert_called_once_with("tok-broken")


class AccountExpiryAndSchedulingTests(unittest.TestCase):
    def test_get_text_access_token_skips_50_consecutive_expired_web_accounts(self) -> None:
        now_ts = int(time.time())
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            items = [
                {
                    "access_token": _make_jwt(now_ts - 3600, sub=f"expired-{i}"),
                    "email": f"expired{i}@example.com",
                    "password": "secret",
                    "source_type": "web",
                    "status": "正常",
                    "upload_quota": 1,
                }
                for i in range(50)
            ]
            healthy_token = _make_jwt(now_ts + 7 * 86400, sub="healthy-1")
            items.append({
                "access_token": healthy_token,
                "email": "healthy@example.com",
                "password": "secret",
                "refresh_token": "rt-healthy",
                "source_type": "oauth_login",
                "status": "正常",
                "upload_quota": 15,
            })
            service.add_account_items(items)

            with patch("services.account_service.log_service.add"):
                picked_text = service.get_text_access_token()
                picked_upload = service.get_text_access_token(required_upload_quota=1)

            self.assertEqual(picked_text, healthy_token)
            self.assertEqual(picked_upload, healthy_token)
            # 顺带触发了部分已过期无 refresh_token 账号入队后台重登
            marked_relogin = [acc for acc in service._accounts.values() if acc.get("needs_relogin")]
            self.assertGreaterEqual(len(marked_relogin), 1)

    def test_best_fit_upload_selection_avoids_deadlock_after_mark_text_failed(self) -> None:
        now_ts = int(time.time())
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            tok_small = _make_jwt(now_ts + 5 * 86400, sub="small")
            tok_large = _make_jwt(now_ts + 5 * 86400, sub="large")
            service.add_account_items([
                {
                    "access_token": tok_small,
                    "email": "small@example.com",
                    "refresh_token": "rt-1",
                    "status": "正常",
                    "upload_quota": 1,
                },
                {
                    "access_token": tok_large,
                    "email": "large@example.com",
                    "refresh_token": "rt-2",
                    "status": "正常",
                    "upload_quota": 15,
                },
            ])

            self.assertEqual(service.get_text_access_token(required_upload_quota=1), tok_small)
            service.mark_text_failed(tok_small, cooldown_secs=60.0)
            self.assertEqual(service.get_text_access_token(required_upload_quota=1), tok_large)

            # 成功后清除惩罚，恢复 best-fit 优先级
            service.mark_text_used(tok_small)
            self.assertEqual(service.get_text_access_token(required_upload_quota=1), tok_small)

    def test_refresh_access_token_without_force_handles_locally_expired_missing_rt(self) -> None:
        now_ts = int(time.time())
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            tok_expired_creds = _make_jwt(now_ts - 60, sub="exp-creds")
            tok_expired_nocreds = _make_jwt(now_ts - 60, sub="exp-nocreds")
            tok_expiring_valid = _make_jwt(now_ts + 6 * 3600, sub="expiring-ok")
            service.add_account_items([
                {
                    "access_token": tok_expired_creds,
                    "email": "c@example.com",
                    "password": "secret",
                    "status": "正常",
                },
                {
                    "access_token": tok_expired_nocreds,
                    "email": "nc@example.com",
                    "status": "正常",
                },
                {
                    "access_token": tok_expiring_valid,
                    "email": "valid@example.com",
                    "password": "secret",
                    "status": "正常",
                },
            ])

            with (
                patch("services.account_service.log_service.add"),
                patch("services.account_service.config.data", {"auto_remove_invalid_accounts": False}),
            ):
                service.refresh_access_token(tok_expired_creds, force=False, event="test")
                service.refresh_access_token(tok_expired_nocreds, force=False, event="test")
                service.refresh_access_token(tok_expiring_valid, force=False, event="test")

            self.assertTrue(service.get_account(tok_expired_creds)["needs_relogin"])
            self.assertEqual(service.get_account(tok_expired_nocreds)["status"], "异常")
            # 临期但尚未过期的账号前台不立即踢出，交由后台巡检平滑处理
            self.assertFalse(service.get_account(tok_expiring_valid)["needs_relogin"])

    def test_enqueue_expiring_relogin_accounts_backpressure_and_proactive_upgrade(self) -> None:
        now_ts = int(time.time())
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            items = [
                # 2 个已过期有凭证 -> 应立即全部入队
                {
                    "access_token": _make_jwt(now_ts - 100, sub=f"expired-ok-{i}"),
                    "email": f"exp_ok_{i}@example.com",
                    "password": "secret",
                    "status": "正常",
                }
                for i in range(2)
            ] + [
                # 1 个已过期无凭证 -> 应标异常/移除
                {
                    "access_token": _make_jwt(now_ts - 100, sub="expired-dead"),
                    "email": "exp_dead@example.com",
                    "status": "正常",
                }
            ] + [
                # 15 个 12h 内临期有凭证 -> 受队列上限 10 背压，本轮应只入队 8 个（2 + 8 = 10）
                {
                    "access_token": _make_jwt(now_ts + 3600 + i * 60, sub=f"expiring-{i}"),
                    "email": f"expiring_{i}@example.com",
                    "password": "secret",
                    "status": "正常",
                }
                for i in range(15)
            ] + [
                # 5 个远期无 refresh_token web 号 -> 队列非空时本轮不应入队
                {
                    "access_token": _make_jwt(now_ts + 6 * 86400 + i * 60, sub=f"future-{i}"),
                    "email": f"future_{i}@example.com",
                    "password": "secret",
                    "status": "正常",
                }
                for i in range(5)
            ]
            service.add_account_items(items)

            with (
                patch("services.account_service.log_service.add"),
                patch("services.account_service.config.data", {"auto_remove_invalid_accounts": False}),
            ):
                res1 = service.enqueue_expiring_relogin_accounts()

            self.assertEqual(res1["queued_expired"], 2)
            self.assertEqual(res1["removed_expired"], 1)
            self.assertEqual(res1["queued_expiring"], 8)
            self.assertEqual(res1["queued_proactive"], 0)

            # 模拟前 10 个重登完成（获得 refresh_token 且 needs_relogin=False），剩余 7 个临期入队
            for acc in list(service._accounts.values()):
                if acc.get("needs_relogin"):
                    acc["needs_relogin"] = False
                    acc["refresh_token"] = "rt-upgraded"

            with patch("services.account_service.log_service.add"):
                res2 = service.enqueue_expiring_relogin_accounts()
            self.assertEqual(res2["queued_expiring"], 7)
            self.assertEqual(res2["queued_proactive"], 0)

            # 模拟临期全部完成 -> 队列空闲，应低速预升级 2 个远期 web 号
            for acc in list(service._accounts.values()):
                if acc.get("needs_relogin"):
                    acc["needs_relogin"] = False
                    acc["refresh_token"] = "rt-upgraded"

            with patch("services.account_service.log_service.add"):
                res3 = service.enqueue_expiring_relogin_accounts()
            self.assertEqual(res3["queued_expired"], 0)
            self.assertEqual(res3["queued_expiring"], 0)
            self.assertEqual(res3["queued_proactive"], 2)

            # 模拟全局 OAuth 限流冷却期 -> 暂停临期/预升级入队
            for acc in list(service._accounts.values()):
                if acc.get("needs_relogin"):
                    acc["needs_relogin"] = False
                    acc["refresh_token"] = "rt-upgraded"
            service._oauth_relogin_global_cooldown_until = time.monotonic() + 300.0
            with patch("services.account_service.log_service.add"):
                res4 = service.enqueue_expiring_relogin_accounts()
            self.assertEqual(res4["queued_proactive"], 0)


if __name__ == "__main__":
    unittest.main()
