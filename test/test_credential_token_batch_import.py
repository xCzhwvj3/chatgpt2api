from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import PropertyMock, patch

os.environ.setdefault("CHATGPT2API_AUTH_KEY", "test-auth")

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.accounts import create_router
from services.account_service import AccountService
from services.config import ConfigStore
from services.oauth_login_service import parse_credential_token_lines
from services.storage.json_storage import JSONStorageBackend


class CredentialTokenBatchImportTests(unittest.TestCase):
    def test_parse_credential_token_lines_supports_multiple_delimiters_and_skips_noise(self) -> None:
        tok1 = "eyJhbGciOiJSUzI1NiJ9.payload_one_000000000001.signature_one"
        tok2 = "eyJhbGciOiJSUzI1NiJ9.payload_two_000000000002.signature_two"
        tok3 = "eyJhbGciOiJSUzI1NiJ9.payload_three_000000003.signature_three"
        tok4 = "eyJhbGciOiJSUzI1NiJ9.payload_four_0000000004.signature_four"
        raw = "\n".join([
            "\ufeffaccount,password,otp,access_token",
            "# comment line",
            "",
            f"u1@example.com----Pass1!----jbsw y3dp-ehpk3pxp----{tok1}",
            f"u2@example.com,Pass2!,otpauth://totp/OpenAI:u2?secret=JBSWY3DPEHPK3PXQ&issuer=OpenAI,{tok2}",
            f"u3@example.com\tPass3!\t\t{tok3}",
            f"u1@example.com----OtherPass----JBSWY3DPEHPK3PXP----{tok4}",
            f"u4@example.com----Pass4!----JBSWY3DPEHPK3PXP----{tok1}",
            f"bad-otp@example.com----Pass5!----NOT_VALID_BASE32_!!!----{tok4}",
            "说明：发货格式：账号----密码----2fa----AT个人亲测",
            "only-two----columns",
        ])

        records, errors = parse_credential_token_lines(raw)

        self.assertEqual(len(records), 3)
        self.assertEqual(records[0], {
            "access_token": tok1,
            "email": "u1@example.com",
            "password": "Pass1!",
            "totp_secret": "JBSWY3DPEHPK3PXP",
        })
        self.assertEqual(records[1], {
            "access_token": tok2,
            "email": "u2@example.com",
            "password": "Pass2!",
            "totp_secret": "JBSWY3DPEHPK3PXQ",
        })
        self.assertEqual(records[2], {
            "access_token": tok3,
            "email": "u3@example.com",
            "password": "Pass3!",
        })
        self.assertNotIn("totp_secret", records[2])
        self.assertEqual(len(errors), 5)

    def test_api_batch_import_persists_all_fields_and_preserves_existing_source_type(self) -> None:
        tok_existing_old = "eyJhbGciOiJSUzI1NiJ9.existing_old_000000001.sig_old"
        tok_existing_new = "eyJhbGciOiJSUzI1NiJ9.existing_new_000000002.sig_new"
        tok_brand_new = "eyJhbGciOiJSUzI1NiJ9.brand_new_000000000003.sig_new"

        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)
            service.add_account_items([
                {
                    "access_token": tok_existing_old,
                    "refresh_token": "rt-keep-me",
                    "email": "exist@example.com",
                    "source_type": "oauth_login",
                    "status": "正常",
                }
            ])

            app = FastAPI()
            app.include_router(create_router())
            client = TestClient(app)

            file_content = "\n".join([
                f"exist@example.com----UpdatedPass123----JBSWY3DPEHPK3PXP----{tok_existing_new}",
                "",
                f"fresh@example.com----FreshPass456----JBSWY3DPEHPK3PXQ----{tok_brand_new}",
                "",
                "此链接为说明。发货格式：账号----密码----2fa----AT",
            ])

            def _fake_refresh(tokens: list[str], progress_id: str | None = None, defer_invalid_removal: bool = True):
                result = {"refreshed": len(tokens), "errors": [], "items": service.list_accounts(), "relogined": 0}
                if progress_id:
                    for tok in tokens:
                        service.update_refresh_progress(progress_id, tok)
                    service.finish_refresh_progress(progress_id, result)
                return result

            with (
                patch("api.accounts.account_service", service),
                patch.object(ConfigStore, "auth_key", new_callable=PropertyMock, return_value="test-auth"),
                patch.object(service, "refresh_accounts", side_effect=_fake_refresh),
            ):
                resp = client.post(
                    "/api/accounts/credentials/batch-import",
                    headers={"Authorization": "Bearer test-auth"},
                    files={"file": ("accounts.txt", file_content.encode("utf-8"), "text/plain")},
                )

            self.assertEqual(resp.status_code, 200, resp.text)
            body = resp.json()
            self.assertEqual(body["total"], 2)
            self.assertEqual(body["added"], 1)
            self.assertEqual(body["updated"], 1)
            self.assertEqual(len(body["parse_errors"]), 1)
            self.assertTrue(body["progress_id"])

            # 响应中不透出明文密码与 2FA，仅暴露布尔标记
            public_by_email = {item["email"]: item for item in body["items"]}
            self.assertTrue(public_by_email["fresh@example.com"]["has_password"])
            self.assertTrue(public_by_email["fresh@example.com"]["has_totp"])
            self.assertNotIn("password", public_by_email["fresh@example.com"])
            self.assertNotIn("totp_secret", public_by_email["fresh@example.com"])

            # 存储层完整保存 email / password / totp_secret / access_token，且保留已有账号 source_type 和 refresh_token
            saved_by_email = {item["email"]: item for item in storage.load_accounts()}
            self.assertEqual(saved_by_email["fresh@example.com"]["access_token"], tok_brand_new)
            self.assertEqual(saved_by_email["fresh@example.com"]["password"], "FreshPass456")
            self.assertEqual(saved_by_email["fresh@example.com"]["totp_secret"], "JBSWY3DPEHPK3PXQ")
            self.assertEqual(saved_by_email["fresh@example.com"]["source_type"], "web")

            self.assertEqual(saved_by_email["exist@example.com"]["access_token"], tok_existing_new)
            self.assertEqual(saved_by_email["exist@example.com"]["password"], "UpdatedPass123")
            self.assertEqual(saved_by_email["exist@example.com"]["totp_secret"], "JBSWY3DPEHPK3PXP")
            self.assertEqual(saved_by_email["exist@example.com"]["refresh_token"], "rt-keep-me")
            self.assertEqual(saved_by_email["exist@example.com"]["source_type"], "oauth_login")

    def test_api_batch_import_rejects_empty_or_invalid_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            storage = JSONStorageBackend(Path(tmp_dir) / "accounts.json")
            service = AccountService(storage)

            app = FastAPI()
            app.include_router(create_router())
            client = TestClient(app)

            with (
                patch("api.accounts.account_service", service),
                patch.object(ConfigStore, "auth_key", new_callable=PropertyMock, return_value="test-auth"),
            ):
                resp = client.post(
                    "/api/accounts/credentials/batch-import",
                    headers={"Authorization": "Bearer test-auth"},
                    json={"content": "invalid-line-without-separator"},
                )

            self.assertEqual(resp.status_code, 400)


if __name__ == "__main__":
    unittest.main()
