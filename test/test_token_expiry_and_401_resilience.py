from __future__ import annotations

import base64
import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

os.environ.setdefault("CHATGPT2API_AUTH_KEY", "test-auth")

from services.account_service import AccountService
from services.oauth_login_service import OAuthCredential, OAuthLoginError, OAuthLoginService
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

    def test_enqueue_expiring_relogin_accounts_only_queues_expired_unrefreshable(self) -> None:
        now_ts = int(time.time())
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            items = [
                # 2 个已过期有凭证 -> 应立即入队故障重登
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
                # 5 个未过期临期有凭证 -> 不应再被塞进 needs_relogin（交由无损预升级通道）
                {
                    "access_token": _make_jwt(now_ts + 3600 + i * 60, sub=f"expiring-{i}"),
                    "email": f"expiring_{i}@example.com",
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
                res = service.enqueue_expiring_relogin_accounts()

            self.assertEqual(res["queued_expired"], 2)
            self.assertEqual(res["removed_expired"], 1)
            # 未过期临期账号不置 needs_relogin，保持在线服务
            still_valid_relogin = [
                acc for acc in service._accounts.values()
                if str(acc.get("email") or "").startswith("expiring_") and acc.get("needs_relogin")
            ]
            self.assertEqual(still_valid_relogin, [])

    def test_lossless_web_upgrade_preserves_normal_status_and_quota_on_failure(self) -> None:
        now_ts = int(time.time())
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            tok_fail = _make_jwt(now_ts + 5 * 86400, sub="web-fail")
            tok_deact = _make_jwt(now_ts + 5 * 86400 + 60, sub="web-deact")
            service.add_account_items([
                {
                    "access_token": tok_fail,
                    "email": "webfail@example.com",
                    "password": "secret",
                    "source_type": "web",
                    "status": "正常",
                    "quota": 25,
                    "upload_quota": 15,
                },
                {
                    "access_token": tok_deact,
                    "email": "webdeact@example.com",
                    "password": "secret",
                    "source_type": "web",
                    "status": "正常",
                    "quota": 25,
                    "upload_quota": 15,
                },
            ])

            def fake_login(cred, account=None):
                if cred.email == "webdeact@example.com":
                    raise OAuthLoginError("account deactivated", code="account_deactivated", status_code=403)
                raise OAuthLoginError("callback URL 中没有 code 参数 (target=auth.openai.com/consent, http=200)")

            with (
                patch("services.oauth_login_service.oauth_login_service.login_with_credentials", side_effect=fake_login),
                patch("services.account_service.log_service.add"),
                patch.object(service, "_OAUTH_RELOGIN_MIN_INTERVAL_SECONDS", 0.0),
            ):
                # 连续模拟 3 轮失败（手动清退避时间戳）
                for _ in range(3):
                    acc = service._accounts.get(tok_fail)
                    if acc:
                        acc["oauth_upgrade_next_retry_at"] = None
                        acc["last_oauth_relogin_error_at"] = None
                    service.upgrade_web_accounts_without_refresh_token()

                # 第 4 轮应不再尝试已达 3 次失败上限的号
                acc = service._accounts.get(tok_fail)
                acc["last_oauth_relogin_error_at"] = None
                res4 = service.upgrade_web_accounts_without_refresh_token()

            # 停用号仍被自动删除
            self.assertIsNone(service.get_account(tok_deact))
            # 预升级失败 3 次的未过期号仍保持「正常」且额度完好、可被继续调度
            kept = service.get_account(tok_fail)
            self.assertIsNotNone(kept)
            self.assertEqual(kept["status"], "正常")
            self.assertFalse(kept["needs_relogin"])
            self.assertEqual(kept["quota"], 25)
            self.assertEqual(kept["upload_quota"], 15)
            self.assertEqual(kept["oauth_upgrade_fail_count"], 3)
            self.assertEqual(service.get_text_access_token(), tok_fail)
            self.assertEqual(res4["failed"], 0)
            self.assertEqual(res4["upgraded"], 0)

    def test_recover_abnormal_accounts_probes_valid_and_relogins_expired_respecting_cooldown(self) -> None:
        now_utc = datetime.now(timezone.utc)
        old_ts = (now_utc - timedelta(hours=7)).isoformat()
        recent_ts = (now_utc - timedelta(hours=1)).isoformat()
        now_ts = int(time.time())

        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            tok_valid_due = _make_jwt(now_ts + 5 * 86400, sub="abn-valid-due")
            tok_valid_cooling = _make_jwt(now_ts + 5 * 86400, sub="abn-valid-cool")
            tok_exp_due = _make_jwt(now_ts - 3600, sub="abn-exp-due")
            tok_perm_bad = _make_jwt(now_ts - 3600, sub="abn-perm-bad")
            tok_new_oauth = _make_jwt(now_ts + 9 * 86400, sub="abn-exp-relogged")

            service.add_account_items([
                {
                    "access_token": tok_valid_due,
                    "email": "valid_due@example.com",
                    "password": "secret",
                    "status": "异常",
                    "quota": 0,
                    "last_oauth_relogin_error": "callback URL 中没有 code 参数",
                    "last_oauth_relogin_error_at": old_ts,
                },
                {
                    "access_token": tok_valid_cooling,
                    "email": "valid_cool@example.com",
                    "password": "secret",
                    "status": "异常",
                    "quota": 0,
                    "last_oauth_relogin_error": "callback URL 中没有 code 参数",
                    "last_oauth_relogin_error_at": recent_ts,
                },
                {
                    "access_token": tok_exp_due,
                    "email": "exp_due@example.com",
                    "password": "secret",
                    "status": "异常",
                    "quota": 0,
                    "last_oauth_relogin_error": "callback URL 中没有 code 参数",
                    "last_oauth_relogin_error_at": old_ts,
                },
                {
                    "access_token": tok_perm_bad,
                    "email": "perm_bad@example.com",
                    "password": "wrong",
                    "status": "异常",
                    "quota": 0,
                    "last_oauth_relogin_error": "密码校验失败 (invalid_credentials)",
                    "last_oauth_relogin_error_at": old_ts,
                },
            ])

            class FakeBackend:
                def __init__(self, access_token: str) -> None:
                    self.access_token = access_token

                def get_user_info(self) -> dict:
                    return {
                        "email": "valid_due@example.com" if self.access_token == tok_valid_due else "exp_due@example.com",
                        "type": "free",
                        "quota": 25,
                        "upload_quota": 15,
                        "status": "正常",
                    }

                def close(self) -> None:
                    pass

            with (
                patch("services.openai_backend_api.OpenAIBackendAPI", FakeBackend),
                patch(
                    "services.oauth_login_service.oauth_login_service.login_with_credentials",
                    return_value={"access_token": tok_new_oauth, "refresh_token": "rt-recovered", "id_token": ""},
                ),
                patch("services.account_service.log_service.add"),
                patch.object(service, "_OAUTH_RELOGIN_MIN_INTERVAL_SECONDS", 0.0),
            ):
                res = service.recover_abnormal_accounts()

            self.assertEqual(res["recovered_probe"], 1)
            self.assertEqual(res["recovered_relogin"], 1)
            self.assertEqual(res["failed"], 0)

            # 1. 未过期且过冷却的异常号通过轻量探活直接恢复正常与额度
            acct_valid = service.get_account(tok_valid_due)
            self.assertEqual(acct_valid["status"], "正常")
            self.assertEqual(acct_valid["quota"], 25)
            self.assertEqual(acct_valid["abnormal_recovery_attempts"], 0)
            # 2. 冷却未到的保持异常不打扰
            self.assertEqual(service.get_account(tok_valid_cooling)["status"], "异常")
            # 3. 已过期可自愈的异常号通过 OAuth 重登恢复正常并拿到 refresh_token
            acct_relogged = service.get_account(tok_new_oauth)
            self.assertIsNotNone(acct_relogged)
            self.assertEqual(acct_relogged["status"], "正常")
            self.assertEqual(acct_relogged["refresh_token"], "rt-recovered")
            # 4. 永久密码错误异常号跳过不重试
            acct_perm = service.get_account(tok_perm_bad)
            self.assertEqual(acct_perm["status"], "异常")
            self.assertEqual(acct_perm["abnormal_recovery_attempts"], 0)


class OAuthLoginDiagnosticTests(unittest.TestCase):
    @staticmethod
    def _fake_resp(status_code: int, payload: dict | None = None, *, url: str = "", headers: dict | None = None):
        body = payload or {}
        return SimpleNamespace(
            status_code=status_code,
            url=url,
            headers=headers or {},
            text=json.dumps(body),
            json=lambda: body,
        )

    def test_mfa_email_otp_and_callback_missing_code_diagnostics(self) -> None:
        svc = OAuthLoginService()
        cred = OAuthCredential(email="u@example.com", password="pw", totp_secret="JBSWY3DPEHPK3PXP")

        # 场景 1：2FA 提交后遇到 email_otp_verification
        fake_session_otp = MagicMock()
        fake_session_otp.get.return_value = self._fake_resp(200, url="https://auth.openai.com/log-in/password")
        fake_session_otp.post.side_effect = [
            self._fake_resp(
                200,
                {"continue_url": "https://auth.openai.com/mfa-challenge/fac-1", "page": {"type": "mfa_challenge"}},
            ),
            self._fake_resp(200, {}),
            self._fake_resp(
                200,
                {
                    "continue_url": "https://auth.openai.com/email-verification",
                    "page": {"type": "email_otp_verification"},
                },
            ),
        ]
        with (
            patch("services.oauth_login_service.requests.Session", return_value=fake_session_otp),
            patch("services.oauth_login_service.generate_totp", return_value="123456"),
        ):
            with self.assertRaises(OAuthLoginError) as ctx_otp:
                svc.login_with_credentials(cred)
        self.assertEqual(ctx_otp.exception.code, "email_otp_verification")

        # 场景 2：跳转终点非 callback URL 时，报错附带 page_type 与脱敏 target 路径（不泄露敏感 query）
        fake_session_nocode = MagicMock()
        fake_session_nocode.get.side_effect = [
            self._fake_resp(200, url="https://auth.openai.com/log-in/password"),
            self._fake_resp(200, url="https://auth.openai.com/workspace?secret=hidden"),
        ]
        fake_session_nocode.post.return_value = self._fake_resp(
            200,
            {
                "continue_url": "https://auth.openai.com/workspace?secret=hidden",
                "page": {"type": "workspace_selection"},
            },
        )
        with patch("services.oauth_login_service.requests.Session", return_value=fake_session_nocode):
            with self.assertRaises(OAuthLoginError) as ctx_nocode:
                svc.login_with_credentials(cred)
        msg = str(ctx_nocode.exception)
        self.assertIn("page=workspace_selection", msg)
        self.assertIn("target=auth.openai.com/workspace", msg)
        self.assertIn("http=200", msg)
        self.assertNotIn("secret=hidden", msg)


if __name__ == "__main__":
    unittest.main()
