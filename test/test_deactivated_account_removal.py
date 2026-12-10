from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("CHATGPT2API_AUTH_KEY", "test-auth")

from services.account_service import AccountService
from services.oauth_login_service import OAuthLoginError
from services.storage.database_storage import DatabaseStorageBackend
from services.storage.json_storage import JSONStorageBackend


class DeactivatedAccountRemovalTests(unittest.TestCase):
    def test_oauth_relogin_account_deactivated_removes_account(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            service.add_account_items([
                {
                    "access_token": "tok-deact",
                    "email": "deact@example.com",
                    "password": "secret",
                    "totp_secret": "JBSWY3DPEHPK3PXP",
                    "status": "正常",
                    "needs_relogin": True,
                }
            ])

            exc = OAuthLoginError(
                "2FA 校验失败：账号已被禁用 (account_deactivated)",
                code="account_deactivated",
                status_code=403,
            )
            with (
                patch("services.oauth_login_service.oauth_login_service.login_with_credentials", side_effect=exc),
                patch("services.account_service.log_service.add") as mock_log,
            ):
                recovered = service._recover_relogin_account("tok-deact")

            self.assertFalse(recovered)
            self.assertIsNone(service.get_account("tok-deact"))
            self.assertEqual(storage.load_accounts(), [])
            summaries = [call.args[1] for call in mock_log.call_args_list]
            self.assertIn("账号已停用-自动移除", summaries)
            self.assertNotIn("账号已停用-标记禁用", summaries)

    def test_manual_relogin_progress_marks_removed_on_deactivated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            service.add_account_items([
                {
                    "access_token": "tok-manual",
                    "email": "manual@example.com",
                    "password": "secret",
                    "status": "异常",
                }
            ])
            progress_id = "prog-deact-test"
            service.init_relogin_progress(progress_id, 1)

            exc = OAuthLoginError(
                "2FA 校验失败：账号已被禁用 (account_deactivated)",
                code="account_deactivated",
                status_code=403,
            )
            with patch("services.oauth_login_service.oauth_login_service.login_with_credentials", side_effect=exc):
                ok = service._relogin_single_account("tok-manual", "manual_relogin", progress_id=progress_id)

            self.assertFalse(ok)
            self.assertIsNone(service.get_account("tok-manual"))
            progress = service.get_relogin_progress(progress_id)
            self.assertIsNotNone(progress)
            self.assertEqual(progress["results"][0]["status"], "已移除")

    def test_fetch_remote_info_removes_account_when_is_deactivated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            service.add_account_items([
                {
                    "access_token": "tok-remote-deact",
                    "email": "remote@example.com",
                    "status": "正常",
                }
            ])

            fake_backend = MagicMock()
            fake_backend.get_user_info.return_value = {
                "email": "remote@example.com",
                "user_id": "user-1",
                "type": "free",
                "quota": 0,
                "status": "正常",
                "is_deactivated": True,
            }
            with (
                patch("services.openai_backend_api.OpenAIBackendAPI", return_value=fake_backend),
                patch("services.account_service.log_service.add") as mock_log,
            ):
                result = service.fetch_remote_info("tok-remote-deact", event="refresh_accounts")

            self.assertIsNone(result)
            self.assertIsNone(service.get_account("tok-remote-deact"))
            self.assertEqual(storage.load_accounts(), [])
            summaries = [call.args[1] for call in mock_log.call_args_list]
            self.assertIn("账号已停用-自动移除", summaries)

    def test_startup_load_removes_legacy_deactivated_but_keeps_manual_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            storage.save_accounts([
                {
                    "access_token": "tok-legacy-deact",
                    "email": "legacy@example.com",
                    "status": "禁用",
                    "last_oauth_relogin_error": "2FA 校验失败：账号已被禁用 (account_deactivated)",
                },
                {
                    "access_token": "tok-manual-disabled",
                    "email": "manual-disabled@example.com",
                    "status": "禁用",
                },
                {
                    "access_token": "tok-ok",
                    "email": "ok@example.com",
                    "status": "正常",
                },
            ])

            with patch("services.account_service.log_service.add") as mock_log:
                service = AccountService(storage)

            self.assertIsNone(service.get_account("tok-legacy-deact"))
            self.assertIsNotNone(service.get_account("tok-manual-disabled"))
            self.assertIsNotNone(service.get_account("tok-ok"))
            persisted_tokens = {item["access_token"] for item in storage.load_accounts()}
            self.assertEqual(persisted_tokens, {"tok-manual-disabled", "tok-ok"})
            summaries = [call.args[1] for call in mock_log.call_args_list]
            self.assertTrue(any("启动自动移除 1 个已停用禁用账号" in s for s in summaries))

    def test_startup_load_incremental_database_removes_legacy_deactivated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "accounts.db"
            storage = DatabaseStorageBackend(f"sqlite:///{db_path}")
            storage.save_accounts([
                {
                    "access_token": "tok-db-deact",
                    "email": "db-deact@example.com",
                    "status": "禁用",
                    "last_oauth_relogin_error": "2FA 校验失败：账号已被禁用 (account_deactivated)",
                },
                {
                    "access_token": "tok-db-ok",
                    "email": "db-ok@example.com",
                    "status": "正常",
                },
            ])

            with patch("services.account_service.log_service.add"):
                service = AccountService(storage)

            self.assertIsNone(service.get_account("tok-db-deact"))
            self.assertIsNotNone(service.get_account("tok-db-ok"))
            remaining = {item["access_token"] for item in storage.load_accounts()}
            self.assertEqual(remaining, {"tok-db-ok"})


if __name__ == "__main__":
    unittest.main()
