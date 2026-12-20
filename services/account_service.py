from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import BoundedSemaphore, Condition, Event, Lock, Thread
from typing import Any

from services.config import config
from services.log_service import (
    LOG_TYPE_ACCOUNT,
    log_service,
)
from services.storage.account_identity import (
    backfill_identity_fields,
    decode_jwt_payload,
    deduplicate_account_records,
    extract_account_identity_tokens,
    merge_duplicate_accounts,
    merge_imported_account,
)
from services.storage.base import StorageBackend
from utils.helper import anonymize_token


class AccountService:
    """账号池服务，使用 token -> account 的 dict 保存账号。"""

    _NEW_ACCOUNT_INVALID_GRACE_SECONDS = 10 * 60
    _INVALID_CONFIRM_SECONDS = 30
    _ACCESS_TOKEN_REFRESH_SKEW_SECONDS = 24 * 60 * 60
    _REFRESH_TOKEN_KEEPALIVE_SECONDS = 3 * 24 * 60 * 60
    _TEXT_LIMIT_COOLDOWN_HOURS = 24
    _UPLOAD_LIMIT_COOLDOWN_HOURS = 24
    _IMAGE_LIMIT_COOLDOWN_HOURS = 24
    _REFRESH_TOKEN_KEEPALIVE_ERROR_BACKOFF_SECONDS = 6 * 60 * 60
    _REFRESH_TOKEN_KEEPALIVE_BATCH_SIZE = 3
    _TOKEN_REFRESH_ERROR_BACKOFF_SECONDS = 5 * 60
    _OAUTH_RELOGIN_ERROR_BACKOFF_SECONDS = 10 * 60
    _OAUTH_RELOGIN_MAX_CONCURRENCY = 2
    _OAUTH_RELOGIN_MIN_INTERVAL_SECONDS = 2.0
    _OAUTH_RELOGIN_RATE_LIMIT_COOLDOWN_SECONDS = 5 * 60
    _OAUTH_RELOGIN_BACKGROUND_WAIT_SECONDS = 60.0
    _OAUTH_RELOGIN_WORKER_BATCH_SIZE = 4
    _OAUTH_RELOGIN_MAX_ATTEMPTS = 3
    # 后台巡检降频与低并发限制，避免单出口短时突发请求触发上游风控
    _WATCHER_REFRESH_MAX_CONCURRENCY = 2
    _WATCHER_LIMITED_BATCH_SIZE = 10
    _WATCHER_EXPIRING_TOKEN_BATCH_SIZE = 10
    _WATCHER_EXPIRING_RELOGIN_BATCH_SIZE = 10
    _WATCHER_EXPIRING_RELOGIN_QUEUE_LIMIT = 10
    _WATCHER_PROACTIVE_UPGRADE_BATCH_SIZE = 2
    _WATCHER_LIMITED_NO_RESET_REPROBE_SECONDS = 60 * 60
    _TEXT_FAIL_COOLDOWN_SECONDS = 30.0
    _OAUTH_UPGRADE_MAX_FAILS = 3
    _OAUTH_UPGRADE_RETRY_BACKOFF_SECONDS = (6 * 60 * 60, 24 * 60 * 60)
    _ABNORMAL_RECOVERY_COOLDOWN_SECONDS = 6 * 60 * 60
    _ABNORMAL_RECOVERY_MAX_ATTEMPTS = 3
    _ABNORMAL_RECOVERY_BATCH_SIZE = 2
    _PERMANENT_ABNORMAL_KEYWORDS = (
        "invalid_credentials",
        "密码错误",
        "invalid email or password",
        "missing_totp_secret",
    )
    # 命中这些错误说明旧会话或 refresh_token 已被上游吊销，需回退走标准 OAuth 重登换新会话
    _OAUTH_RELOGIN_TRIGGER_KEYWORDS = (
        "refresh_token_invalidated",
        "app_session_terminated",
        "refresh_token_reused",
        "your session has ended",
        "invalid_grant",
        "oauth_refresh_http_401",
    )
    _OAUTH_TOKEN_URL = "https://auth.openai.com/oauth/token"
    _OAUTH_CLIENT_ID = "app_2SKx67EdpoN0G6j64rFvigXD"
    _OAUTH_USER_AGENT = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/145.0.0.0 Safari/537.36"
    )

    # 刷新进度追踪
    _refresh_progress: dict[str, dict] = {}
    _refresh_progress_lock = Lock()
    # 重新登录进度追踪
    _relogin_progress: dict[str, dict] = {}
    _relogin_progress_lock = Lock()

    def __init__(self, storage_backend: StorageBackend):
        self.storage = storage_backend
        self._lock = Lock()
        self._persist_lock = Lock()
        self._token_refresh_locks: dict[str, Lock] = {}
        self._oauth_relogin_semaphore = BoundedSemaphore(self._OAUTH_RELOGIN_MAX_CONCURRENCY)
        self._oauth_relogin_pace_lock = Lock()
        self._last_oauth_relogin_at = 0.0
        self._oauth_relogin_global_cooldown_until = 0.0
        self._relogin_wakeup_cond = Condition()
        self._relogin_wakeup_flag = False
        self._image_slot_condition = Condition(self._lock)
        self._index = 0
        self._accounts = self._load_accounts()
        self._image_inflight: dict[str, int] = {}
        self._image_cooldown_until: dict[str, float] = {}
        self._image_consecutive_fails: dict[str, int] = {}
        self._text_cooldown_until: dict[str, float] = {}
        self._text_consecutive_fails: dict[str, int] = {}
        self._last_text_used_flush: dict[str, float] = {}
        self._watcher_limited_probe_at: dict[str, float] = {}
        self._token_aliases: dict[str, str] = {}
        self._cumulative_total = self._load_cumulative_total()
        self._last_alert_counts = self._count_total_and_active_locked()

    def _get_cumulative_file(self) -> Path:
        from services.config import DATA_DIR
        return DATA_DIR / ".cumulative_total"

    def _load_cumulative_total(self) -> int:
        try:
            f = self._get_cumulative_file()
            if f.exists():
                return int(f.read_text().strip())
        except Exception:
            pass
        return len(self._accounts)

    def _save_cumulative_total(self) -> None:
        try:
            self._get_cumulative_file().write_text(str(self._cumulative_total))
        except Exception:
            pass

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _decode_jwt_payload(token: str) -> dict:
        return decode_jwt_payload(token)

    @staticmethod
    def _parse_time(value: object) -> datetime | None:
        raw = str(value or "").strip()
        if not raw:
            return None
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except Exception:
            try:
                parsed = datetime.strptime(raw, "%Y-%m-%d %H:%M:%S")
            except Exception:
                return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    @staticmethod
    def _timestamp_to_iso(value: object) -> str:
        try:
            ts = int(value)
        except (TypeError, ValueError):
            return ""
        tz = timezone(timedelta(hours=8))
        return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone(tz).isoformat()

    @staticmethod
    def _is_deactivated_account_record(account: dict) -> bool:
        """判断账号是否为上游明确停用（account_deactivated）后遗留的禁用记录。"""
        if str(account.get("status") or "").strip() != "禁用":
            return False
        error_fields = (
            account.get("last_oauth_relogin_error"),
            account.get("last_refresh_error"),
            account.get("last_token_refresh_error"),
        )
        return any("account_deactivated" in str(err or "").lower() for err in error_fields)

    def _load_accounts(self) -> dict[str, dict]:
        raw_accounts = self.storage.load_accounts()
        normalized_items = [
            normalized
            for item in raw_accounts
            if (normalized := self._normalize_account(item)) is not None
        ]
        deduped_items, removed = deduplicate_account_records(normalized_items)
        accounts: dict[str, dict] = {}
        deactivated_tokens: list[str] = []
        for item in deduped_items:
            normalized = self._normalize_account(item)
            if normalized is None:
                continue
            if self._is_deactivated_account_record(normalized):
                deactivated_tokens.append(normalized["access_token"])
                continue
            accounts[normalized["access_token"]] = normalized
        if removed > 0 or deactivated_tokens:
            # 启动加载若发现历史重复账号或已停用禁用账号，立即回写清理后的列表
            try:
                if removed > 0 or not getattr(self.storage, "supports_incremental_accounts", False):
                    self.storage.save_accounts([dict(item) for item in accounts.values()])
                else:
                    self.storage.delete_accounts_by_tokens(
                        deactivated_tokens,
                        [dict(item) for item in accounts.values()],
                    )
            except Exception as exc:
                print(f"[accounts] failed to persist cleaned accounts on startup: {exc}", flush=True)
            if removed > 0:
                log_service.add(
                    LOG_TYPE_ACCOUNT,
                    f"启动自动合并清理 {removed} 条重复账号",
                    {"removed": removed, "remaining": len(accounts)},
                )
            if deactivated_tokens:
                log_service.add(
                    LOG_TYPE_ACCOUNT,
                    f"启动自动移除 {len(deactivated_tokens)} 个已停用禁用账号",
                    {"removed": len(deactivated_tokens), "remaining": len(accounts)},
                )
        return accounts

    def _save_accounts(self) -> None:
        self._persist_full()

    def _persist_full(self) -> None:
        """在独立持久化锁下执行全量保存，避免持有账号主锁阻塞请求调度。"""
        with self._persist_lock:
            with self._lock:
                all_accounts = [dict(item) for item in self._accounts.values()]
            self.storage.save_accounts(all_accounts)

    def _persist_upsert_tokens(self, tokens: list[str]) -> None:
        """按最新内存快照增量持久化指定账号；锁顺序固定为 _persist_lock -> _lock，防止旧快照覆盖新状态。"""
        target_tokens = list(dict.fromkeys(str(token or "").strip() for token in tokens if str(token or "").strip()))
        if not target_tokens:
            return
        with self._persist_lock:
            with self._lock:
                resolved_tokens = list(dict.fromkeys(self._resolve_access_token_locked(token) for token in target_tokens))
                if self.storage.supports_incremental_accounts:
                    upsert_items = [dict(self._accounts[tk]) for tk in resolved_tokens if tk in self._accounts]
                    missing_tokens = [tk for tk in resolved_tokens if tk not in self._accounts]
                    all_accounts: list[dict[str, Any]] = []
                else:
                    upsert_items = []
                    missing_tokens = []
                    all_accounts = [dict(item) for item in self._accounts.values()]
            if self.storage.supports_incremental_accounts:
                if upsert_items:
                    self.storage.upsert_accounts(upsert_items, all_accounts)
                if missing_tokens:
                    self.storage.delete_accounts_by_tokens(missing_tokens, all_accounts)
            else:
                self.storage.save_accounts(all_accounts)

    def _persist_delete_tokens(self, tokens: list[str]) -> None:
        """按最新内存快照增量删除指定账号，若并发重新导入则自动转为更新。"""
        target_tokens = list(dict.fromkeys(str(token or "").strip() for token in tokens if str(token or "").strip()))
        if not target_tokens:
            return
        with self._persist_lock:
            with self._lock:
                if self.storage.supports_incremental_accounts:
                    delete_tokens: list[str] = []
                    upsert_items: list[dict[str, Any]] = []
                    seen_upserts: set[str] = set()
                    for raw_token in target_tokens:
                        resolved = self._resolve_access_token_locked(raw_token)
                        if resolved in self._accounts:
                            if resolved not in seen_upserts:
                                seen_upserts.add(resolved)
                                upsert_items.append(dict(self._accounts[resolved]))
                        else:
                            delete_tokens.append(raw_token)
                            if resolved and resolved != raw_token:
                                delete_tokens.append(resolved)
                    all_accounts: list[dict[str, Any]] = []
                else:
                    delete_tokens = []
                    upsert_items = []
                    all_accounts = [dict(item) for item in self._accounts.values()]
            if self.storage.supports_incremental_accounts:
                if delete_tokens:
                    self.storage.delete_accounts_by_tokens(delete_tokens, all_accounts)
                if upsert_items:
                    self.storage.upsert_accounts(upsert_items, all_accounts)
            else:
                self.storage.save_accounts(all_accounts)

    def _persist_token_rotation(self, old_token: str, new_token: str) -> None:
        """在独立持久化锁下原子同步 access_token 轮换结果。"""
        with self._persist_lock:
            with self._lock:
                latest_token = self._resolve_access_token_locked(new_token)
                latest_account = dict(self._accounts[latest_token]) if latest_token in self._accounts else None
                all_accounts = (
                    []
                    if self.storage.supports_incremental_accounts
                    else [dict(item) for item in self._accounts.values()]
                )
            if self.storage.supports_incremental_accounts:
                if latest_account is not None:
                    self.storage.replace_account_token(old_token, latest_account, all_accounts)
                else:
                    cleanup_tokens = [tk for tk in {old_token, new_token, latest_token} if tk]
                    self.storage.delete_accounts_by_tokens(cleanup_tokens, all_accounts)
            else:
                self.storage.save_accounts(all_accounts)

    def _persist_account_mutations(
        self,
        *,
        replacements: list[tuple[str, str]] | None = None,
        upserts: list[str] | None = None,
        deletes: list[str] | None = None,
    ) -> None:
        """在持久化锁下按序同步删除、token 轮换替换与增量 upsert，确保库与内存一致。"""
        rep_list = [
            (str(o or "").strip(), str(n or "").strip())
            for o, n in (replacements or [])
            if str(o or "").strip() and str(n or "").strip()
        ]
        upsert_list = list(dict.fromkeys(str(tk or "").strip() for tk in (upserts or []) if str(tk or "").strip()))
        delete_list = list(dict.fromkeys(str(tk or "").strip() for tk in (deletes or []) if str(tk or "").strip()))
        if not rep_list and not upsert_list and not delete_list:
            return

        with self._persist_lock:
            with self._lock:
                if self.storage.supports_incremental_accounts:
                    delete_tokens: list[str] = []
                    replace_ops: list[tuple[str, dict[str, Any]]] = []
                    upsert_items: list[dict[str, Any]] = []
                    handled_tokens: set[str] = set()

                    for raw_del in delete_list:
                        if raw_del not in self._accounts:
                            delete_tokens.append(raw_del)

                    for old_tk, new_tk in rep_list:
                        latest_tk = self._resolve_access_token_locked(new_tk)
                        if latest_tk in self._accounts:
                            replace_ops.append((old_tk, dict(self._accounts[latest_tk])))
                            handled_tokens.add(latest_tk)
                        else:
                            for tk in (old_tk, new_tk, latest_tk):
                                if tk and tk not in self._accounts:
                                    delete_tokens.append(tk)

                    for raw_up in upsert_list:
                        latest_tk = self._resolve_access_token_locked(raw_up)
                        if latest_tk in handled_tokens:
                            continue
                        if latest_tk in self._accounts:
                            upsert_items.append(dict(self._accounts[latest_tk]))
                            handled_tokens.add(latest_tk)
                        else:
                            delete_tokens.append(raw_up)
                            if latest_tk and latest_tk != raw_up:
                                delete_tokens.append(latest_tk)

                    delete_tokens = list(dict.fromkeys(delete_tokens))
                    all_accounts: list[dict[str, Any]] = []
                else:
                    delete_tokens = []
                    replace_ops = []
                    upsert_items = []
                    all_accounts = [dict(item) for item in self._accounts.values()]

            if self.storage.supports_incremental_accounts:
                if delete_tokens:
                    self.storage.delete_accounts_by_tokens(delete_tokens, all_accounts)
                for old_tk, latest_acc in replace_ops:
                    self.storage.replace_account_token(old_tk, latest_acc, all_accounts)
                if upsert_items:
                    self.storage.upsert_accounts(upsert_items, all_accounts)
            else:
                self.storage.save_accounts(all_accounts)

    def _count_total_and_active_locked(self) -> tuple[int, int]:
        total = len(self._accounts)
        active = sum(1 for item in self._accounts.values() if item.get("status") == "正常")
        return total, active

    def _check_account_alert_locked(self) -> None:
        current_counts = self._count_total_and_active_locked()
        if current_counts == self._last_alert_counts:
            return
        self._last_alert_counts = current_counts

        alert_cfg = config.get_account_alert_settings()
        if not alert_cfg.get("enabled"):
            return
        webhook_url = str(alert_cfg.get("webhook_url") or "").strip()
        if not webhook_url:
            return

        total, active = current_counts
        min_total = int(alert_cfg.get("min_total") or 0)
        min_active = int(alert_cfg.get("min_active") or 0)
        if total >= min_total and active >= min_active:
            return

        # 在后台线程发送告警，避免持有账号锁时发生网络阻塞
        Thread(
            target=self._send_account_alert,
            args=(total, active, alert_cfg),
            daemon=True,
        ).start()

    @staticmethod
    def _send_account_alert(total: int, active: int, alert_cfg: dict[str, object]) -> None:
        from curl_cffi import requests

        webhook_url = str(alert_cfg.get("webhook_url") or "").strip()
        api_key = str(alert_cfg.get("api_key") or "").strip()
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["x-api-key"] = api_key
        payload = {
            "title": str(alert_cfg.get("title") or "chat2api 告警"),
            "template": str(alert_cfg.get("template") or "orange"),
            "message": str(alert_cfg.get("message") or "账号/正常账号已低于警戒值，尽快补充账号"),
        }
        try:
            resp = requests.post(webhook_url, headers=headers, json=payload, timeout=10)
            if resp.status_code >= 400:
                log_service.add(
                    LOG_TYPE_ACCOUNT,
                    "账号告警通知发送失败",
                    {"status_code": resp.status_code, "total": total, "active": active},
                )
                return
            log_service.add(
                LOG_TYPE_ACCOUNT,
                "已发送账号低水位告警通知",
                {"total": total, "active": active},
            )
        except Exception as exc:
            log_service.add(
                LOG_TYPE_ACCOUNT,
                "账号告警通知异常",
                {"error": str(exc), "total": total, "active": active},
            )

    @staticmethod
    def _extract_feature_limit_from_progress(limits_progress: Any, feature_name: str) -> tuple[int | None, str | None]:
        if not isinstance(limits_progress, list):
            return None, None
        for item in limits_progress:
            if isinstance(item, dict) and item.get("feature_name") == feature_name:
                return max(0, int(item.get("remaining") or 0)), str(item.get("reset_after") or "") or None
        return None, None

    @classmethod
    def _extract_upload_limit_from_progress(cls, limits_progress: Any) -> tuple[int | None, str | None]:
        return cls._extract_feature_limit_from_progress(limits_progress, "file_upload")

    @staticmethod
    def _sync_upload_limit_in_progress(
        limits_progress: Any,
        remaining: int,
        reset_after: str | None = None,
    ) -> list[dict]:
        return AccountService._sync_feature_limit_in_progress(
            limits_progress,
            "file_upload",
            remaining,
            reset_after,
        )

    @staticmethod
    def _sync_feature_limit_in_progress(
        limits_progress: Any,
        feature_name: str,
        remaining: int,
        reset_after: str | None = None,
    ) -> list[dict]:
        items = [dict(item) if isinstance(item, dict) else item for item in (limits_progress if isinstance(limits_progress, list) else [])]
        for item in items:
            if isinstance(item, dict) and item.get("feature_name") == feature_name:
                item["remaining"] = max(0, int(remaining))
                if reset_after:
                    item["reset_after"] = reset_after
                return items
        entry: dict[str, Any] = {"feature_name": feature_name, "remaining": max(0, int(remaining))}
        if reset_after:
            entry["reset_after"] = reset_after
        items.append(entry)
        return items

    @classmethod
    def _is_cooldown_active(cls, until_value: Any, now: datetime | None = None) -> bool:
        until = cls._parse_time(until_value)
        if until is None:
            return False
        current_now = now or datetime.now(timezone.utc)
        return until > current_now

    @classmethod
    def _is_text_cooldown_active(cls, account: dict, now: datetime | None = None) -> bool:
        if not isinstance(account, dict):
            return False
        return cls._is_cooldown_active(account.get("text_limited_until"), now)

    @classmethod
    def _is_upload_cooldown_active(cls, account: dict, now: datetime | None = None) -> bool:
        if not isinstance(account, dict):
            return False
        return cls._is_cooldown_active(account.get("upload_limited_until"), now)

    @classmethod
    def _is_image_cooldown_active(cls, account: dict, now: datetime | None = None) -> bool:
        if not isinstance(account, dict):
            return False
        return cls._is_cooldown_active(account.get("image_limited_until"), now)

    @classmethod
    def _is_text_available(cls, account: dict, now: datetime | None = None) -> bool:
        if not isinstance(account, dict):
            return False
        if cls._is_text_cooldown_active(account, now):
            return False
        # 文本冷却到期后自动恢复可用，无需等待巡检
        if account.get("text_limited_until"):
            return True
        raw = account.get("text_available")
        return True if raw is None else bool(raw)

    @classmethod
    def _effective_image_quota(cls, account: dict, now: datetime | None = None) -> int:
        if not isinstance(account, dict):
            return 0
        if cls._is_image_cooldown_active(account, now):
            return 0
        try:
            return max(0, int(account.get("quota") or 0))
        except (TypeError, ValueError):
            return 0

    @classmethod
    def _effective_upload_quota(cls, account: dict, now: datetime | None = None) -> int | None:
        if not isinstance(account, dict):
            return 0
        if cls._is_upload_cooldown_active(account, now):
            return 0
        raw = account.get("upload_quota")
        if raw is None:
            extracted, _ = cls._extract_upload_limit_from_progress(account.get("limits_progress"))
            return extracted
        try:
            return max(0, int(raw))
        except (TypeError, ValueError):
            return None

    @classmethod
    def _has_enough_upload_quota(
        cls,
        account: dict,
        required_upload_quota: int = 0,
        now: datetime | None = None,
    ) -> bool:
        if required_upload_quota <= 0:
            return True
        if not isinstance(account, dict):
            return False
        if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
            return False
        if cls._is_upload_cooldown_active(account, now):
            return False
        quota = cls._effective_upload_quota(account, now)
        if quota is None:
            return True
        return quota >= required_upload_quota

    @classmethod
    def _is_text_account_available(
        cls,
        account: dict,
        required_upload_quota: int = 0,
        now: datetime | None = None,
    ) -> bool:
        if not isinstance(account, dict):
            return False
        if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
            return False
        if cls._is_unrefreshable_expired_account(account):
            return False
        if not cls._is_text_available(account, now):
            return False
        return cls._has_enough_upload_quota(account, required_upload_quota, now)

    @classmethod
    def _upload_quota_sort_key(cls, account: dict) -> tuple[int, int, str]:
        """按剩余上传额度升序排列（最小够用优先），无上限账号排在有明确额度的账号之后。"""
        quota = cls._effective_upload_quota(account)
        last_used = str(account.get("last_used_at") or "")
        if quota is None:
            return (1, 0, last_used)
        return (0, quota, last_used)

    @classmethod
    def _is_image_account_available(
        cls,
        account: dict,
        required_upload_quota: int = 0,
        now: datetime | None = None,
    ) -> bool:
        if not isinstance(account, dict):
            return False
        if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
            return False
        if cls._is_unrefreshable_expired_account(account):
            return False
        if cls._effective_image_quota(account, now) <= 0:
            return False
        return cls._has_enough_upload_quota(account, required_upload_quota, now)

    @classmethod
    def _derive_status(cls, account: dict, now: datetime | None = None) -> str:
        """按三维度综合计算账号状态：仅当文本、上传、生图全部不可用时标记为限流。"""
        current_status = str(account.get("status") or "正常")
        if current_status in {"禁用", "异常"}:
            return current_status
        text_ok = cls._is_text_available(account, now)
        image_ok = cls._effective_image_quota(account, now) > 0
        upload_quota = cls._effective_upload_quota(account, now)
        upload_ok = upload_quota is None or upload_quota > 0
        if not text_ok and not image_ok and not upload_ok:
            return "限流"
        return "正常"

    @classmethod
    def _account_matches_plan_type(cls, account: dict, plan_type: str | None = None) -> bool:
        if not plan_type:
            return True
        normalized_plan = cls._normalize_account_type(plan_type)
        normalized_account = cls._normalize_account_type(account.get("type"))
        if not normalized_plan or not normalized_account:
            return False
        return normalized_plan.lower() == normalized_account.lower()

    @classmethod
    def _account_matches_source_type(cls, account: dict, source_type: str | None = None) -> bool:
        if not source_type:
            return True
        return cls._normalize_source_type(account.get("source_type")) == cls._normalize_source_type(source_type)

    @classmethod
    def _account_matches_any_plan_type(cls, account: dict, plan_types: set[str] | tuple[str, ...] | None = None) -> bool:
        if not plan_types:
            return True
        normalized_account = cls._normalize_account_type(account.get("type"))
        normalized_plans = {
            normalized
            for plan_type in plan_types
            if (normalized := cls._normalize_account_type(plan_type))
        }
        return bool(normalized_account and normalized_account in normalized_plans)

    @staticmethod
    def _normalize_source_type(value: object) -> str:
        return str(value or "web").strip().lower() or "web"

    @staticmethod
    def _normalize_account_type(value: object) -> str | None:
        raw = str(value or "").strip()
        if not raw:
            return None
        key = raw.lower().replace("-", "_").replace(" ", "_")
        compact = key.replace("_", "")
        aliases = {
            "free": "free",
            "plus": "Plus",
            "pro": "Pro",
            "prolite": "ProLite",
            "team": "Team",
            "business": "Team",
            "enterprise": "Enterprise",
        }
        return aliases.get(compact) or aliases.get(key) or raw

    def _search_account_type(self, payload: object) -> str | None:
        if isinstance(payload, dict):
            for key in ("plan_type", "account_plan", "account_type", "subscription_type", "type"):
                plan = self._normalize_account_type(payload.get(key))
                if plan:
                    return plan
            for value in payload.values():
                plan = self._search_account_type(value)
                if plan:
                    return plan
        elif isinstance(payload, list):
            for value in payload:
                plan = self._search_account_type(value)
                if plan:
                    return plan
        return None

    def _normalize_account(self, item: dict) -> dict | None:
        if not isinstance(item, dict):
            return None
        access_token = item.get("access_token") or item.get("accessToken") or ""
        if not access_token:
            return None
        normalized = dict(item)
        normalized.pop("accessToken", None)
        normalized["access_token"] = access_token
        # 自动从 JWT 声明补齐缺失的 email / user_id，确保导入阶段即可识别账号唯一身份
        normalized = backfill_identity_fields(normalized)
        if str(normalized.get("type") or "").strip().lower() == "codex":
            normalized["export_type"] = "codex"
            normalized.pop("type", None)
        normalized["type"] = normalized.get("type") or "free"
        normalized["status"] = normalized.get("status") or "正常"
        normalized["quota"] = max(0, int(normalized.get("quota") if normalized.get("quota") is not None else 0))
        normalized["email"] = str(normalized.get("email") or "").strip() or None
        normalized["user_id"] = str(normalized.get("user_id") or "").strip() or None
        normalized["proxy"] = str(normalized.get("proxy") or "").strip()
        source_type = normalized.get("source_type")
        if not source_type and str(normalized.get("export_type") or "").strip().lower() == "codex":
            source_type = "codex"
        normalized["source_type"] = self._normalize_source_type(source_type)
        limits_progress = normalized.get("limits_progress")
        normalized["limits_progress"] = limits_progress if isinstance(limits_progress, list) else []
        extracted_upload_quota, extracted_upload_restore_at = self._extract_upload_limit_from_progress(normalized["limits_progress"])
        raw_upload_quota = normalized.get("upload_quota")
        if raw_upload_quota is None:
            normalized["upload_quota"] = extracted_upload_quota
        else:
            try:
                normalized["upload_quota"] = max(0, int(raw_upload_quota))
            except (TypeError, ValueError):
                normalized["upload_quota"] = extracted_upload_quota
        normalized["upload_restore_at"] = normalized.get("upload_restore_at") or extracted_upload_restore_at or None
        normalized["upload_limited_until"] = normalized.get("upload_limited_until") or None
        raw_text_until = normalized.get("text_limited_until") or None
        if raw_text_until and self._is_cooldown_active(raw_text_until):
            normalized["text_available"] = False
            normalized["text_limited_until"] = raw_text_until
        else:
            normalized["text_limited_until"] = None
            raw_text_available = normalized.get("text_available")
            normalized["text_available"] = True if raw_text_available is None or raw_text_until else bool(raw_text_available)
        raw_image_until = normalized.get("image_limited_until") or None
        normalized["image_limited_until"] = raw_image_until if (raw_image_until and self._is_cooldown_active(raw_image_until)) else None
        normalized["default_model_slug"] = normalized.get("default_model_slug") or None
        normalized["restore_at"] = normalized.get("restore_at") or None
        normalized["success"] = int(normalized.get("success") or 0)
        normalized["fail"] = int(normalized.get("fail") or 0)
        normalized["invalid_count"] = int(normalized.get("invalid_count") or 0)
        normalized["last_used_at"] = normalized.get("last_used_at")
        normalized["last_invalid_at"] = normalized.get("last_invalid_at") or None
        normalized["last_refresh_error"] = normalized.get("last_refresh_error") or None
        normalized["last_refresh_error_at"] = normalized.get("last_refresh_error_at") or None
        normalized["last_token_refresh_at"] = normalized.get("last_token_refresh_at") or None
        normalized["last_token_refresh_error"] = normalized.get("last_token_refresh_error") or None
        normalized["last_token_refresh_error_at"] = normalized.get("last_token_refresh_error_at") or None
        normalized["last_oauth_relogin_error"] = normalized.get("last_oauth_relogin_error") or None
        normalized["last_oauth_relogin_error_at"] = normalized.get("last_oauth_relogin_error_at") or None
        normalized["needs_relogin"] = bool(normalized.get("needs_relogin"))
        normalized["needs_relogin_at"] = normalized.get("needs_relogin_at") or None
        normalized["relogin_fail_count"] = max(0, int(normalized.get("relogin_fail_count") or 0))
        normalized["oauth_upgrade_fail_count"] = max(0, int(normalized.get("oauth_upgrade_fail_count") or 0))
        normalized["oauth_upgrade_next_retry_at"] = normalized.get("oauth_upgrade_next_retry_at") or None
        normalized["abnormal_recovery_attempts"] = max(0, int(normalized.get("abnormal_recovery_attempts") or 0))
        normalized["last_abnormal_recovery_at"] = normalized.get("last_abnormal_recovery_at") or None
        normalized["created_at"] = normalized.get("created_at") or AccountService._now()
        return normalized

    @staticmethod
    def sanitize_public_account(account: dict) -> dict:
        """返回给管理端前端前剔除密码与 2FA 密钥明文，仅暴露是否已配置的标记。"""
        public_item = dict(account)
        has_password = bool(str(public_item.pop("password", "") or "").strip())
        has_totp = bool(str(public_item.pop("totp_secret", "") or "").strip())
        public_item["has_password"] = has_password
        public_item["has_totp"] = has_totp
        return public_item

    @staticmethod
    def _jwt_exp(access_token: str) -> int:
        try:
            return int(AccountService._decode_jwt_payload(access_token).get("exp") or 0)
        except (TypeError, ValueError):
            return 0

    @classmethod
    def _token_expires_in(cls, access_token: str) -> int | None:
        exp = cls._jwt_exp(access_token)
        if exp <= 0:
            return None
        return exp - int(time.time())

    @classmethod
    def _token_needs_refresh(cls, access_token: str, *, force: bool = False) -> bool:
        if force:
            return True
        remaining = cls._token_expires_in(access_token)
        return remaining is not None and remaining <= cls._ACCESS_TOKEN_REFRESH_SKEW_SECONDS

    @classmethod
    def _is_token_locally_expired(cls, access_token: str) -> bool:
        remaining = cls._token_expires_in(access_token)
        return remaining is not None and remaining <= 0

    @classmethod
    def _is_unrefreshable_expired_account(cls, account: dict) -> bool:
        if not isinstance(account, dict):
            return False
        token = str(account.get("access_token") or "").strip()
        if not token:
            return False
        if str(account.get("refresh_token") or "").strip():
            return False
        return cls._is_token_locally_expired(token)

    @classmethod
    def _token_issued_at(cls, access_token: str) -> datetime | None:
        try:
            iat = int(cls._decode_jwt_payload(access_token).get("iat") or 0)
        except (TypeError, ValueError):
            return None
        if iat <= 0:
            return None
        return datetime.fromtimestamp(iat, tz=timezone.utc)

    @staticmethod
    def _safe_response_text(response: object, limit: int = 300) -> str:
        try:
            return str(getattr(response, "text", "") or "")[:limit]
        except Exception:
            return ""

    def _resolve_access_token_locked(self, access_token: str) -> str:
        token = str(access_token or "").strip()
        seen: set[str] = set()
        while token and token not in self._accounts and token in self._token_aliases and token not in seen:
            seen.add(token)
            token = self._token_aliases.get(token, token)
        return token

    def resolve_access_token(self, access_token: str) -> str:
        if not access_token:
            return ""
        with self._lock:
            return self._resolve_access_token_locked(access_token)

    def _get_account_for_token(self, access_token: str) -> tuple[str, dict | None]:
        with self._lock:
            resolved = self._resolve_access_token_locked(access_token)
            account = self._accounts.get(resolved)
            return resolved, dict(account) if account else None

    def _record_token_refresh_error(self, access_token: str, event: str, error: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        persisted_token = ""
        with self._lock:
            resolved = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(resolved)
            if current is None:
                return
            next_item = dict(current)
            next_item["last_token_refresh_error"] = str(error or "refresh token failed")
            next_item["last_token_refresh_error_at"] = now
            account = self._normalize_account(next_item)
            if account is not None:
                self._accounts[resolved] = account
                persisted_token = resolved
        if persisted_token:
            self._persist_upsert_tokens([persisted_token])
        log_service.add(
            LOG_TYPE_ACCOUNT,
            "refresh_token 刷新 access_token 失败",
            {"source": event, "token": anonymize_token(access_token), "error": str(error or "")},
        )

    def _recent_token_refresh_error(self, account: dict) -> bool:
        last_error_at = self._parse_time(account.get("last_token_refresh_error_at"))
        if last_error_at is None:
            return False
        return (datetime.now(timezone.utc) - last_error_at).total_seconds() < self._TOKEN_REFRESH_ERROR_BACKOFF_SECONDS

    @classmethod
    def _should_retry_oauth_login(cls, error: str) -> bool:
        """判断 refresh_token 失败是否属于上游吊销会话，应回退走标准 OAuth 重登。"""
        lowered = str(error or "").strip().lower()
        if not lowered:
            return False
        return any(keyword in lowered for keyword in cls._OAUTH_RELOGIN_TRIGGER_KEYWORDS)

    @staticmethod
    def _has_oauth_relogin_credentials(account: dict | None) -> bool:
        if not isinstance(account, dict):
            return False
        return bool(str(account.get("email") or "").strip() and str(account.get("password") or "").strip())

    def _recent_oauth_relogin_error(self, account: dict) -> bool:
        last_error_at = self._parse_time(account.get("last_oauth_relogin_error_at"))
        if last_error_at is None:
            return False
        return (datetime.now(timezone.utc) - last_error_at).total_seconds() < self._OAUTH_RELOGIN_ERROR_BACKOFF_SECONDS

    def _record_oauth_relogin_error(self, access_token: str, event: str, error: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        persisted_token = ""
        email = ""
        with self._lock:
            resolved = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(resolved)
            if current is None:
                return
            email = str(current.get("email") or "").strip()
            next_item = dict(current)
            next_item["last_oauth_relogin_error"] = str(error or "oauth relogin failed")
            next_item["last_oauth_relogin_error_at"] = now
            account = self._normalize_account(next_item)
            if account is not None:
                self._accounts[resolved] = account
                persisted_token = resolved
        if persisted_token:
            self._persist_upsert_tokens([persisted_token])
        log_service.add(
            LOG_TYPE_ACCOUNT,
            "OAuth 重新登录失败",
            {
                "source": event,
                "token": anonymize_token(access_token),
                "email": email,
                "error": str(error or ""),
            },
        )

    def _recent_refresh_token_keepalive_error(self, account: dict, now: datetime) -> bool:
        last_error_at = self._parse_time(account.get("last_token_refresh_error_at"))
        if last_error_at is None:
            return False
        return (now - last_error_at).total_seconds() < self._REFRESH_TOKEN_KEEPALIVE_ERROR_BACKOFF_SECONDS

    def _refresh_token_keepalive_anchor(self, account: dict) -> datetime | None:
        return (
            self._parse_time(account.get("last_token_refresh_at"))
            or self._token_issued_at(str(account.get("access_token") or ""))
            or self._parse_time(account.get("created_at"))
        )

    def _refresh_token_keepalive_due_at(self, account: dict, now: datetime) -> datetime | None:
        if not str(account.get("refresh_token") or "").strip():
            return None
        if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
            return None
        if self._recent_refresh_token_keepalive_error(account, now):
            return None
        anchor = self._refresh_token_keepalive_anchor(account)
        if anchor is None:
            return now
        due_at = anchor + timedelta(seconds=self._REFRESH_TOKEN_KEEPALIVE_SECONDS)
        return due_at if due_at <= now else None

    def _request_access_token_refresh(self, refresh_token: str, account: dict | None = None) -> dict[str, str]:
        from curl_cffi import requests
        from services.proxy_service import proxy_settings

        session = requests.Session(
            **proxy_settings.build_session_kwargs(
                account=account, impersonate="chrome110", verify=True, upstream=True
            )
        )
        try:
            response = session.post(
                self._OAUTH_TOKEN_URL,
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": self._OAUTH_USER_AGENT,
                },
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": self._OAUTH_CLIENT_ID,
                },
                timeout=60,
            )
            data = response.json() if response.text else {}
            if response.status_code != 200 or not isinstance(data, dict) or not data.get("access_token"):
                detail = ""
                if isinstance(data, dict):
                    detail = str(data.get("error_description") or data.get("error") or data.get("message") or "")
                detail = detail or self._safe_response_text(response)
                raise RuntimeError(f"oauth_refresh_http_{response.status_code}{': ' + detail if detail else ''}")
            return {
                "access_token": str(data.get("access_token") or "").strip(),
                "refresh_token": str(data.get("refresh_token") or refresh_token).strip(),
                "id_token": str(data.get("id_token") or "").strip(),
            }
        finally:
            session.close()

    def _migrate_runtime_token_state_locked(
        self,
        old_token: str,
        new_token: str,
        *,
        clear_penalties: bool = False,
    ) -> None:
        """在持有主锁前提下，将旧 token 的内存运行态与别名迁移至新 token。"""
        if not old_token or not new_token or old_token == new_token:
            return
        self._token_aliases[old_token] = new_token
        old_inflight = int(self._image_inflight.pop(old_token, 0))
        if old_inflight:
            self._image_inflight[new_token] = int(self._image_inflight.get(new_token, 0)) + old_inflight
        old_cooldown = float(self._image_cooldown_until.pop(old_token, 0.0))
        if old_cooldown and not clear_penalties:
            self._image_cooldown_until[new_token] = max(
                old_cooldown,
                float(self._image_cooldown_until.get(new_token, 0.0)),
            )
        old_fails = int(self._image_consecutive_fails.pop(old_token, 0))
        if old_fails and not clear_penalties:
            self._image_consecutive_fails[new_token] = max(
                old_fails,
                int(self._image_consecutive_fails.get(new_token, 0)),
            )
        old_text_cooldown = float(self._text_cooldown_until.pop(old_token, 0.0))
        if old_text_cooldown and not clear_penalties:
            self._text_cooldown_until[new_token] = max(
                old_text_cooldown,
                float(self._text_cooldown_until.get(new_token, 0.0)),
            )
        old_text_fails = int(self._text_consecutive_fails.pop(old_token, 0))
        if old_text_fails and not clear_penalties:
            self._text_consecutive_fails[new_token] = max(
                old_text_fails,
                int(self._text_consecutive_fails.get(new_token, 0)),
            )
        old_flush = self._last_text_used_flush.pop(old_token, 0.0)
        if old_flush:
            self._last_text_used_flush[new_token] = max(
                old_flush,
                float(self._last_text_used_flush.get(new_token, 0.0)),
            )
        old_probe = self._watcher_limited_probe_at.pop(old_token, 0.0)
        if old_probe:
            self._watcher_limited_probe_at[new_token] = max(
                old_probe,
                float(self._watcher_limited_probe_at.get(new_token, 0.0)),
            )
        old_refresh_lock = self._token_refresh_locks.pop(old_token, None)
        if old_refresh_lock is not None:
            self._token_refresh_locks.setdefault(new_token, old_refresh_lock)

    def _apply_refreshed_tokens(
        self,
        old_access_token: str,
        token_data: dict,
        event: str,
        *,
        restore_abnormal: bool = False,
    ) -> str:
        now = datetime.now(timezone.utc).isoformat()
        with self._image_slot_condition:
            old_token = self._resolve_access_token_locked(old_access_token)
            current = self._accounts.get(old_token)
            if current is None:
                return old_token
            new_token = str(token_data.get("access_token") or old_token).strip()
            if not new_token:
                return old_token

            next_item = dict(current)
            next_item["access_token"] = new_token
            if token_data.get("refresh_token"):
                next_item["refresh_token"] = str(token_data.get("refresh_token") or "").strip()
            if token_data.get("id_token"):
                next_item["id_token"] = str(token_data.get("id_token") or "").strip()
            next_item["last_token_refresh_at"] = now
            next_item["last_token_refresh_error"] = None
            next_item["last_token_refresh_error_at"] = None
            next_item["last_oauth_relogin_error"] = None
            next_item["last_oauth_relogin_error_at"] = None
            next_item["needs_relogin"] = False
            next_item["needs_relogin_at"] = None
            next_item["relogin_fail_count"] = 0
            next_item["oauth_upgrade_fail_count"] = 0
            next_item["oauth_upgrade_next_retry_at"] = None
            next_item["abnormal_recovery_attempts"] = 0
            next_item["last_abnormal_recovery_at"] = None
            next_item["invalid_count"] = 0
            next_item["last_invalid_at"] = None
            next_item["last_refresh_error"] = None
            next_item["last_refresh_error_at"] = None
            if restore_abnormal and next_item.get("status") == "异常":
                next_item["status"] = "正常"
                next_item["status"] = self._derive_status(next_item)

            account = self._normalize_account(next_item)
            if account is None:
                return old_token

            rotated = new_token != old_token
            if rotated:
                self._accounts.pop(old_token, None)
                self._migrate_runtime_token_state_locked(
                    old_token,
                    new_token,
                    clear_penalties=restore_abnormal,
                )
            elif restore_abnormal:
                self._image_cooldown_until.pop(new_token, None)
                self._image_consecutive_fails.pop(new_token, None)
                self._text_cooldown_until.pop(new_token, None)
                self._text_consecutive_fails.pop(new_token, None)
            self._accounts[new_token] = account
            self._check_account_alert_locked()
            self._image_slot_condition.notify_all()

        if rotated:
            self._persist_token_rotation(old_token, new_token)
        else:
            self._persist_upsert_tokens([new_token])
        log_service.add(
            LOG_TYPE_ACCOUNT,
            "refresh_token 已刷新 access_token",
            {"source": event, "token": anonymize_token(new_token), "rotated": rotated},
        )
        return new_token

    def _attempt_oauth_relogin_locked(
        self,
        access_token: str,
        account: dict,
        event: str,
        *,
        respect_backoff: bool = True,
        acquire_timeout: float | None = None,
    ) -> tuple[bool, str, str, str]:
        """在已持有单账号刷新锁的前提下执行标准 OAuth 重登，受全局并发信号量限流保护。"""
        email = str(account.get("email") or "").strip()
        password = str(account.get("password") or "").strip()
        totp_secret = str(account.get("totp_secret") or "").strip()
        if not email or not password:
            return False, access_token, "missing_credentials", "无邮箱密码"

        if respect_backoff and self._recent_oauth_relogin_error(account):
            return False, access_token, "relogin_backoff", "处于 OAuth 重登冷却期"

        # 单出口遇到 auth.openai.com 429 时全局熔断冷却，避免继续高频重登升级为封号
        if time.monotonic() < self._oauth_relogin_global_cooldown_until:
            return False, access_token, "relogin_rate_limited", "OAuth 登录触发全局限流冷却"

        if acquire_timeout is None:
            acquired = self._oauth_relogin_semaphore.acquire()
        else:
            acquired = self._oauth_relogin_semaphore.acquire(timeout=max(0.0, float(acquire_timeout)))
        if not acquired:
            return False, access_token, "relogin_busy", "OAuth 重登并发队列繁忙"

        try:
            with self._oauth_relogin_pace_lock:
                now_mono = time.monotonic()
                if now_mono < self._oauth_relogin_global_cooldown_until:
                    return False, access_token, "relogin_rate_limited", "OAuth 登录触发全局限流冷却"
                scheduled = max(now_mono, self._last_oauth_relogin_at + self._OAUTH_RELOGIN_MIN_INTERVAL_SECONDS)
                self._last_oauth_relogin_at = scheduled
                pace_wait = scheduled - now_mono
            if pace_wait > 0:
                time.sleep(pace_wait)

            from services.oauth_login_service import (
                OAuthCredential,
                oauth_login_service,
            )

            cred = OAuthCredential(email=email, password=password, totp_secret=totp_secret)
            tokens = oauth_login_service.login_with_credentials(cred, account=account)
        except Exception as exc:
            err_code = str(getattr(exc, "code", "") or "").strip()
            err_status = int(getattr(exc, "status_code", 0) or 0)
            err_msg = str(exc or "OAuth 重新登录失败")
            if err_code == "account_deactivated":
                self.delete_accounts([access_token], quiet=True)
                log_service.add(
                    LOG_TYPE_ACCOUNT,
                    "账号已停用-自动移除",
                    {
                        "source": event,
                        "token": anonymize_token(access_token),
                        "email": email,
                        "error": err_msg,
                    },
                )
                return False, access_token, err_code, err_msg
            self._record_oauth_relogin_error(access_token, event, err_msg)
            if err_code == "rate_limit_exceeded" or err_status == 429:
                with self._oauth_relogin_pace_lock:
                    self._oauth_relogin_global_cooldown_until = max(
                        self._oauth_relogin_global_cooldown_until,
                        time.monotonic() + self._OAUTH_RELOGIN_RATE_LIMIT_COOLDOWN_SECONDS,
                    )
                log_service.add(
                    LOG_TYPE_ACCOUNT,
                    "OAuth 重新登录触发限流，全局暂停自动重登 5 分钟",
                    {
                        "source": event,
                        "token": anonymize_token(access_token),
                        "email": email,
                        "error": err_msg,
                    },
                )
            return False, access_token, err_code or "oauth_relogin_failed", err_msg
        finally:
            self._oauth_relogin_semaphore.release()

        new_token = self._apply_refreshed_tokens(
            access_token,
            tokens,
            f"{event}:oauth_relogin",
            restore_abnormal=True,
        )
        log_service.add(
            LOG_TYPE_ACCOUNT,
            "OAuth 重新登录成功",
            {
                "source": event,
                "old_token": anonymize_token(access_token),
                "new_token": anonymize_token(new_token),
                "email": email,
            },
        )
        return True, new_token, "", ""

    def signal_relogin_worker(self) -> None:
        """唤醒独立后台重登任务线程（新 401 账号入队或服务退出时调用）。"""
        with self._relogin_wakeup_cond:
            self._relogin_wakeup_flag = True
            self._relogin_wakeup_cond.notify_all()

    def wait_for_relogin_wakeup(self, stop_event: Event, timeout: float = 30.0) -> None:
        """等待新待重登任务到达或超时，响应 stop_event 退出。"""
        if stop_event.is_set():
            return
        with self._relogin_wakeup_cond:
            if not self._relogin_wakeup_flag and not stop_event.is_set():
                self._relogin_wakeup_cond.wait(timeout=max(0.5, float(timeout)))
            self._relogin_wakeup_flag = False

    def mark_account_needs_relogin(
        self,
        access_token: str,
        event: str,
        *,
        reason: str = "",
        force_oauth: bool = False,
    ) -> bool:
        """标记 401/会话失效账号待后台异步重登，立即移出实时调度队列而不阻塞前台请求。

        仅当账号具备可恢复手段（refresh_token 或邮箱+密码）时标记为 needs_relogin 并唤醒后台任务；
        完全无法恢复的账号直接按原逻辑走 remove_invalid_token。
        """
        if not access_token:
            return False
        now_iso = datetime.now(timezone.utc).isoformat()
        persisted_token = ""
        resolved_token = ""
        email = ""
        marked_newly = False
        unrecoverable = False
        with self._lock:
            resolved_token = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(resolved_token)
            if current is None:
                return False
            if current.get("status") == "禁用":
                return False
            email = str(current.get("email") or "").strip()
            has_refresh_token = bool(str(current.get("refresh_token") or "").strip())
            has_oauth_creds = self._has_oauth_relogin_credentials(current)
            recoverable = has_oauth_creds if force_oauth else (has_refresh_token or has_oauth_creds)
            if recoverable:
                next_item = dict(current)
                marked_newly = not bool(current.get("needs_relogin"))
                next_item["needs_relogin"] = True
                next_item["needs_relogin_at"] = current.get("needs_relogin_at") or now_iso
                if reason:
                    next_item["last_refresh_error"] = str(reason)[:200]
                    next_item["last_refresh_error_at"] = now_iso
                account = self._normalize_account(next_item)
                if account is not None:
                    self._accounts[resolved_token] = account
                    persisted_token = resolved_token
            else:
                unrecoverable = True
                if current.get("needs_relogin"):
                    next_item = dict(current)
                    next_item["needs_relogin"] = False
                    next_item["needs_relogin_at"] = None
                    account = self._normalize_account(next_item)
                    if account is not None:
                        self._accounts[resolved_token] = account
                        persisted_token = resolved_token

        if unrecoverable:
            if persisted_token:
                self._persist_upsert_tokens([persisted_token])
            if not force_oauth:
                self.remove_invalid_token(resolved_token, event)
            return False

        if persisted_token:
            self._persist_upsert_tokens([persisted_token])
            self.signal_relogin_worker()
            if marked_newly:
                log_service.add(
                    LOG_TYPE_ACCOUNT,
                    "账号遇到 401，已标记待后台重新登录",
                    {
                        "source": event,
                        "token": anonymize_token(resolved_token),
                        "email": email,
                        "reason": str(reason or "")[:200],
                    },
                )
        return bool(persisted_token)

    def refresh_access_token(self, access_token: str, *, force: bool = False, event: str = "refresh_access_token") -> str:
        """按账号粒度执行 refresh_token 刷新；若上游吊销会话，仅标记待后台 OAuth 重登，不阻塞调用方。"""
        if not access_token:
            return ""
        with self._lock:
            initial_token = self._resolve_access_token_locked(access_token)
            initial_account = self._accounts.get(initial_token)
            if not initial_account:
                return access_token
            active_token = str(initial_account.get("access_token") or initial_token or access_token)
            is_locally_expired = self._is_token_locally_expired(active_token)
            if not self._token_needs_refresh(active_token, force=force):
                return active_token
            has_refresh_token = bool(str(initial_account.get("refresh_token") or "").strip())
            has_oauth_creds = self._has_oauth_relogin_credentials(initial_account)
            if not has_refresh_token and not ((force and has_oauth_creds) or is_locally_expired):
                return active_token
            if not force and has_refresh_token and self._recent_token_refresh_error(initial_account):
                return active_token
            account_lock = self._token_refresh_locks.setdefault(active_token, Lock())

        with account_lock:
            resolved_token, account = self._get_account_for_token(access_token)
            if not account:
                return access_token
            current_token = str(account.get("access_token") or resolved_token or access_token)
            if current_token != active_token:
                return current_token
            if not self._token_needs_refresh(current_token, force=force):
                return current_token
            refresh_token = str(account.get("refresh_token") or "").strip()
            if not refresh_token:
                token_expired = self._is_token_locally_expired(current_token)
                if (force or token_expired) and self._has_oauth_relogin_credentials(account):
                    self.mark_account_needs_relogin(
                        current_token,
                        event,
                        reason="access_token expired without refresh_token" if token_expired else "missing refresh_token",
                        force_oauth=True,
                    )
                elif token_expired:
                    self.remove_invalid_token(current_token, event)
                return current_token
            if not force and self._recent_token_refresh_error(account):
                return current_token
            try:
                token_data = self._request_access_token_refresh(refresh_token, account)
            except Exception as exc:
                error_str = str(exc or "")
                self._record_token_refresh_error(current_token, event, error_str)
                if self._should_retry_oauth_login(error_str) and self._has_oauth_relogin_credentials(account):
                    self.mark_account_needs_relogin(
                        current_token,
                        event,
                        reason=error_str,
                        force_oauth=True,
                    )
                return current_token
            return self._apply_refreshed_tokens(current_token, token_data, event)

    def _clear_needs_relogin(self, access_token: str, *, increment_fail: bool = False) -> int:
        persisted_token = ""
        fail_count = 0
        with self._lock:
            resolved = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(resolved)
            if current is None:
                return 0
            next_item = dict(current)
            if increment_fail:
                fail_count = max(0, int(current.get("relogin_fail_count") or 0)) + 1
                next_item["relogin_fail_count"] = fail_count
                if fail_count >= self._OAUTH_RELOGIN_MAX_ATTEMPTS:
                    next_item["needs_relogin"] = False
                    next_item["needs_relogin_at"] = None
            else:
                fail_count = max(0, int(current.get("relogin_fail_count") or 0))
                next_item["needs_relogin"] = False
                next_item["needs_relogin_at"] = None
            account = self._normalize_account(next_item)
            if account is not None:
                self._accounts[resolved] = account
                persisted_token = resolved
        if persisted_token:
            self._persist_upsert_tokens([persisted_token])
        return fail_count

    def list_pending_relogin_tokens(self, *, limit: int | None = None) -> list[str]:
        """按 FIFO 顺序返回当前可立即由后台任务处理的待重登账号（自动跳过冷却中账号）。"""
        mono_now = time.monotonic()
        global_cooldown_active = mono_now < self._oauth_relogin_global_cooldown_until
        candidates: list[tuple[str, str]] = []
        with self._lock:
            for account in self._accounts.values():
                if not account.get("needs_relogin"):
                    continue
                if account.get("status") == "禁用":
                    continue
                token = str(account.get("access_token") or "").strip()
                if not token:
                    continue
                has_refresh_token = bool(str(account.get("refresh_token") or "").strip())
                has_oauth_creds = self._has_oauth_relogin_credentials(account)
                last_refresh_err = str(account.get("last_token_refresh_error") or "")
                need_oauth_directly = (not has_refresh_token) or self._should_retry_oauth_login(last_refresh_err)
                if not need_oauth_directly:
                    if self._recent_token_refresh_error(account):
                        continue
                else:
                    if has_oauth_creds:
                        if global_cooldown_active or self._recent_oauth_relogin_error(account):
                            continue
                marked_at = str(account.get("needs_relogin_at") or "")
                candidates.append((marked_at, token))
        candidates.sort(key=lambda item: item[0])
        tokens = [token for _, token in candidates]
        if limit is not None and limit > 0:
            return tokens[:limit]
        return tokens

    def _recover_relogin_account(self, access_token: str) -> bool:
        """后台任务恢复单个待重登账号：先试 refresh_token，吊销或缺失时走标准 OAuth 重登。"""
        with self._lock:
            initial_token = self._resolve_access_token_locked(access_token)
            initial_account = self._accounts.get(initial_token)
            if not initial_account or not initial_account.get("needs_relogin"):
                return False
            if initial_account.get("status") == "禁用":
                return False
            active_token = str(initial_account.get("access_token") or initial_token or access_token)
            account_lock = self._token_refresh_locks.setdefault(active_token, Lock())

        should_refresh_remote = False
        recovered_token = ""
        with account_lock:
            resolved_token, account = self._get_account_for_token(access_token)
            if not account or not account.get("needs_relogin") or account.get("status") == "禁用":
                return False
            current_token = str(account.get("access_token") or resolved_token or access_token)
            was_abnormal_or_empty = account.get("status") == "异常" or int(account.get("quota") or 0) <= 0
            refresh_token = str(account.get("refresh_token") or "").strip()
            last_refresh_err = str(account.get("last_token_refresh_error") or "")
            skip_refresh = (not refresh_token) or self._should_retry_oauth_login(last_refresh_err)

            if not skip_refresh:
                if self._recent_token_refresh_error(account):
                    return False
                try:
                    token_data = self._request_access_token_refresh(refresh_token, account)
                except Exception as exc:
                    error_str = str(exc or "")
                    self._record_token_refresh_error(current_token, "relogin_worker", error_str)
                    if not self._should_retry_oauth_login(error_str):
                        # 瞬态网络/5xx 错误保留 needs_relogin，等待退避后重试
                        return False
                else:
                    recovered_token = self._apply_refreshed_tokens(
                        current_token,
                        token_data,
                        "relogin_worker:refresh_token",
                        restore_abnormal=True,
                    )
                    should_refresh_remote = was_abnormal_or_empty

            if not recovered_token:
                # 重新读取账号，确认凭证后执行标准 OAuth 重登
                _, latest_account = self._get_account_for_token(current_token)
                if not latest_account or not latest_account.get("needs_relogin"):
                    return False
                if not self._has_oauth_relogin_credentials(latest_account):
                    self._clear_needs_relogin(current_token, increment_fail=False)
                    self.remove_invalid_token(current_token, "relogin_worker")
                    return False

                ok, new_token, err_code, err_msg = self._attempt_oauth_relogin_locked(
                    current_token,
                    latest_account,
                    "relogin_worker",
                    respect_backoff=True,
                    acquire_timeout=self._OAUTH_RELOGIN_BACKGROUND_WAIT_SECONDS,
                )
                if ok and new_token:
                    recovered_token = new_token
                    should_refresh_remote = was_abnormal_or_empty
                else:
                    if err_code == "account_deactivated":
                        return False
                    if err_code in {"relogin_rate_limited", "relogin_backoff", "relogin_busy"}:
                        return False
                    from services.protocol.conversation import is_tls_connection_error
                    if is_tls_connection_error(err_msg):
                        return False
                    if err_code == "invalid_credentials":
                        self._clear_needs_relogin(current_token, increment_fail=False)
                        self.remove_invalid_token(current_token, "relogin_worker")
                        return False
                    fail_count = self._clear_needs_relogin(current_token, increment_fail=True)
                    if fail_count >= self._OAUTH_RELOGIN_MAX_ATTEMPTS:
                        self.remove_invalid_token(current_token, "relogin_worker")
                    return False

        if recovered_token and should_refresh_remote:
            try:
                self.fetch_remote_info(recovered_token, event="relogin_worker:post_relogin")
            except Exception:
                pass
        return bool(recovered_token)

    def process_pending_relogin_accounts(
        self,
        *,
        stop_event: Event | None = None,
        batch_size: int | None = None,
    ) -> int:
        """消费一批待重登账号，严格受全局并发上限与 2s 起跳节流保护。"""
        limit = batch_size if (batch_size is not None and batch_size > 0) else self._OAUTH_RELOGIN_WORKER_BATCH_SIZE
        targets = self.list_pending_relogin_tokens(limit=limit)
        if not targets:
            return 0
        workers = min(self._OAUTH_RELOGIN_MAX_CONCURRENCY, len(targets))
        print(f"[account-relogin] recovering {len(targets)} accounts (max_workers={workers})")
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = []
            for target_token in targets:
                if stop_event is not None and stop_event.is_set():
                    break
                futures.append(executor.submit(self._recover_relogin_account, target_token))
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as exc:
                    print(f"[account-relogin] worker error: {exc}")
        return len(futures)

    def _relogin_single_account(
        self,
        access_token: str,
        event: str,
        progress_id: str | None = None,
        *,
        respect_backoff: bool = False,
    ) -> bool:
        """通过标准 OAuth 流程重新登录单个账号，复用单账号刷新锁与全局并发信号量。"""
        with self._lock:
            initial_token = self._resolve_access_token_locked(access_token)
            initial_account = self._accounts.get(initial_token)
            if not initial_account:
                if progress_id:
                    self.update_relogin_progress(progress_id, access_token, "跳过", "账号不存在")
                return False
            active_token = str(initial_account.get("access_token") or initial_token or access_token)
            account_lock = self._token_refresh_locks.setdefault(active_token, Lock())

        with account_lock:
            resolved_token, account = self._get_account_for_token(access_token)
            if not account:
                if progress_id:
                    self.update_relogin_progress(progress_id, access_token, "跳过", "账号不存在")
                return False
            current_token = str(account.get("access_token") or resolved_token or access_token)
            ok, new_token, err_code, err_msg = self._attempt_oauth_relogin_locked(
                current_token,
                account,
                event,
                respect_backoff=respect_backoff,
                acquire_timeout=None,
            )

        if ok and new_token:
            # 异常账号在标异常时 quota 会被清零，重登成功后顺手刷新一次远程配额
            try:
                self.fetch_remote_info(new_token, event=f"{event}:post_relogin")
            except Exception:
                pass
            if progress_id:
                self.update_relogin_progress(progress_id, access_token, "成功")
            return True

        if progress_id:
            if err_code == "account_deactivated":
                self.update_relogin_progress(progress_id, access_token, "已移除", err_msg)
            elif err_code == "missing_credentials":
                self.update_relogin_progress(progress_id, access_token, "跳过", err_msg)
            else:
                self.update_relogin_progress(progress_id, access_token, "异常", err_msg)
        return False

    def list_expiring_access_tokens(self, *, limit: int | None = None) -> list[str]:
        candidates: list[tuple[int, str]] = []
        with self._lock:
            for account in self._accounts.values():
                if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
                    continue
                if not str(account.get("refresh_token") or "").strip():
                    continue
                if self._recent_token_refresh_error(account):
                    continue
                token = str(account.get("access_token") or "").strip()
                if not token or not self._token_needs_refresh(token):
                    continue
                candidates.append((self._jwt_exp(token), token))
        candidates.sort(key=lambda item: item[0])
        tokens = [token for _, token in candidates]
        if limit is not None and limit > 0:
            return tokens[:limit]
        return tokens

    def refresh_expiring_access_tokens(self, access_tokens: list[str]) -> dict[str, Any]:
        """仅对临期 access_token 执行 OAuth 刷新，不附带 /backend-api/me 探活。"""
        access_tokens = list(dict.fromkeys(token for token in access_tokens if token))
        if not access_tokens:
            return {"refreshed": 0, "errors": []}

        refreshed = 0
        errors = []
        for access_token in access_tokens:
            before = self.resolve_access_token(access_token)
            after = self.refresh_access_token(before, force=False, event="expiring_access_token_refresh")
            account = self.get_account(after)
            if account and str(account.get("last_token_refresh_error") or "").strip():
                errors.append({
                    "token": anonymize_token(before),
                    "error": str(account.get("last_token_refresh_error") or "refresh token failed"),
                })
                continue
            if account and after != before:
                refreshed += 1

        return {
            "refreshed": refreshed,
            "errors": errors,
        }

    def _handle_expired_without_refresh_tokens(self, tokens: list[str], event: str) -> tuple[int, int]:
        """对缺少 refresh_token 且本地 JWT 已过期的账号触发后台 OAuth 重登或移除。"""
        queued = 0
        removed = 0
        for raw_token in list(dict.fromkeys(t for t in tokens if t)):
            resolved, account = self._get_account_for_token(raw_token)
            if not account:
                continue
            if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
                continue
            if not self._is_unrefreshable_expired_account(account):
                continue
            current_token = str(account.get("access_token") or resolved or raw_token)
            if self._has_oauth_relogin_credentials(account):
                if self.mark_account_needs_relogin(
                    current_token,
                    event,
                    reason="access_token expired without refresh_token",
                    force_oauth=True,
                ):
                    queued += 1
            else:
                self.remove_invalid_token(current_token, event)
                removed += 1
        return queued, removed

    def enqueue_expiring_relogin_accounts(self) -> dict[str, int]:
        """巡检无 refresh_token 且本地已过期的账号：有账密立刻入队故障重登，无账密走异常/移除。"""
        expired_tokens: list[str] = []
        with self._lock:
            for account in self._accounts.values():
                if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
                    continue
                if str(account.get("refresh_token") or "").strip():
                    continue
                token = str(account.get("access_token") or "").strip()
                if not token:
                    continue
                remaining = self._token_expires_in(token)
                if remaining is not None and remaining <= 0:
                    expired_tokens.append(token)

        queued_expired, removed_expired = self._handle_expired_without_refresh_tokens(
            expired_tokens,
            "watcher:expired_without_refresh_token",
        )
        return {
            "queued_expired": queued_expired,
            "removed_expired": removed_expired,
        }

    def _record_oauth_upgrade_failure(
        self,
        access_token: str,
        *,
        pause_immediately: bool = False,
    ) -> int:
        """记录未过期 web 账号预升级失败并设置退避，不修改账号 status 与 quota。"""
        now = datetime.now(timezone.utc)
        persisted_token = ""
        fail_count = 0
        with self._lock:
            resolved = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(resolved)
            if current is None:
                return 0
            next_item = dict(current)
            prev_fails = max(0, int(current.get("oauth_upgrade_fail_count") or 0))
            fail_count = self._OAUTH_UPGRADE_MAX_FAILS if pause_immediately else (prev_fails + 1)
            next_item["oauth_upgrade_fail_count"] = fail_count
            if fail_count >= self._OAUTH_UPGRADE_MAX_FAILS:
                next_item["oauth_upgrade_next_retry_at"] = None
            else:
                backoff_idx = min(fail_count - 1, len(self._OAUTH_UPGRADE_RETRY_BACKOFF_SECONDS) - 1)
                backoff_secs = self._OAUTH_UPGRADE_RETRY_BACKOFF_SECONDS[backoff_idx]
                next_item["oauth_upgrade_next_retry_at"] = (now + timedelta(seconds=backoff_secs)).isoformat()
            account = self._normalize_account(next_item)
            if account is not None:
                self._accounts[resolved] = account
                persisted_token = resolved
        if persisted_token:
            self._persist_upsert_tokens([persisted_token])
        return fail_count

    def upgrade_web_accounts_without_refresh_token(self) -> dict[str, int]:
        """无损预升级仍有效的无 refresh_token 账号：不置 needs_relogin，失败不标异常不清额度。"""
        now = datetime.now(timezone.utc)
        mono_now = time.monotonic()
        expiring_candidates: list[tuple[int, str]] = []
        proactive_candidates: list[tuple[int, str]] = []
        with self._lock:
            if mono_now < self._oauth_relogin_global_cooldown_until:
                return {"upgraded": 0, "failed": 0, "removed": 0, "skipped": 0}
            pending_relogin_count = sum(
                1
                for account in self._accounts.values()
                if account.get("needs_relogin") and account.get("status") != "禁用"
            )
            for account in self._accounts.values():
                if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
                    continue
                if str(account.get("refresh_token") or "").strip():
                    continue
                if not self._has_oauth_relogin_credentials(account):
                    continue
                if int(account.get("oauth_upgrade_fail_count") or 0) >= self._OAUTH_UPGRADE_MAX_FAILS:
                    continue
                next_retry_at = self._parse_time(account.get("oauth_upgrade_next_retry_at"))
                if next_retry_at is not None and next_retry_at > now:
                    continue
                if self._recent_oauth_relogin_error(account):
                    continue
                token = str(account.get("access_token") or "").strip()
                if not token:
                    continue
                remaining = self._token_expires_in(token)
                if remaining is not None and remaining <= 0:
                    continue
                if remaining is not None and remaining <= self._ACCESS_TOKEN_REFRESH_SKEW_SECONDS:
                    expiring_candidates.append((remaining, token))
                else:
                    sort_remaining = remaining if remaining is not None else (1 << 60)
                    proactive_candidates.append((sort_remaining, token))

        targets: list[tuple[str, str]] = []
        if expiring_candidates:
            expiring_candidates.sort(key=lambda item: item[0])
            for _, tok in expiring_candidates[: self._WATCHER_EXPIRING_RELOGIN_BATCH_SIZE]:
                targets.append((tok, "watcher:expiring_oauth_upgrade"))
        elif (
            proactive_candidates
            and pending_relogin_count == 0
            and self._WATCHER_PROACTIVE_UPGRADE_BATCH_SIZE > 0
        ):
            proactive_candidates.sort(key=lambda item: item[0])
            for _, tok in proactive_candidates[: self._WATCHER_PROACTIVE_UPGRADE_BATCH_SIZE]:
                targets.append((tok, "watcher:proactive_oauth_upgrade"))

        upgraded = 0
        failed = 0
        removed = 0
        skipped = 0
        from services.protocol.conversation import is_tls_connection_error

        for target_token, event_name in targets:
            with self._lock:
                if time.monotonic() < self._oauth_relogin_global_cooldown_until:
                    break
                initial_token = self._resolve_access_token_locked(target_token)
                initial_account = self._accounts.get(initial_token)
                if (
                    not initial_account
                    or initial_account.get("status") in {"禁用", "异常"}
                    or initial_account.get("needs_relogin")
                    or str(initial_account.get("refresh_token") or "").strip()
                ):
                    skipped += 1
                    continue
                active_token = str(initial_account.get("access_token") or initial_token or target_token)
                account_lock = self._token_refresh_locks.setdefault(active_token, Lock())

            with account_lock:
                resolved_token, account = self._get_account_for_token(target_token)
                if (
                    not account
                    or account.get("status") in {"禁用", "异常"}
                    or account.get("needs_relogin")
                    or str(account.get("refresh_token") or "").strip()
                ):
                    skipped += 1
                    continue
                current_token = str(account.get("access_token") or resolved_token or target_token)
                if self._is_token_locally_expired(current_token):
                    skipped += 1
                    continue
                ok, _new_token, err_code, err_msg = self._attempt_oauth_relogin_locked(
                    current_token,
                    account,
                    event_name,
                    respect_backoff=True,
                    acquire_timeout=5.0,
                )
                if ok:
                    upgraded += 1
                elif err_code == "account_deactivated":
                    removed += 1
                elif err_code == "relogin_rate_limited":
                    skipped += 1
                    break
                elif err_code in {"relogin_backoff", "relogin_busy"} or is_tls_connection_error(err_msg):
                    skipped += 1
                else:
                    pause_now = err_code in {"invalid_credentials", "email_otp_verification", "missing_totp_secret"}
                    self._record_oauth_upgrade_failure(current_token, pause_immediately=pause_now)
                    failed += 1

        return {
            "upgraded": upgraded,
            "failed": failed,
            "removed": removed,
            "skipped": skipped,
        }

    @classmethod
    def _is_permanent_abnormal_error(cls, account: dict) -> bool:
        combined = " ".join(
            str(account.get(field) or "")
            for field in ("last_oauth_relogin_error", "last_refresh_error")
        ).lower()
        return any(kw in combined for kw in cls._PERMANENT_ABNORMAL_KEYWORDS)

    def _record_abnormal_recovery_attempt(
        self,
        access_token: str,
        *,
        increment_attempt: bool = True,
        exhaust_attempts: bool = False,
    ) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        persisted_token = ""
        attempts = 0
        with self._lock:
            resolved = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(resolved)
            if current is None:
                return 0
            next_item = dict(current)
            prev_attempts = max(0, int(current.get("abnormal_recovery_attempts") or 0))
            if exhaust_attempts:
                attempts = self._ABNORMAL_RECOVERY_MAX_ATTEMPTS
            elif increment_attempt:
                attempts = prev_attempts + 1
            else:
                attempts = prev_attempts
            next_item["abnormal_recovery_attempts"] = attempts
            next_item["last_abnormal_recovery_at"] = now_iso
            account = self._normalize_account(next_item)
            if account is not None:
                self._accounts[resolved] = account
                persisted_token = resolved
        if persisted_token:
            self._persist_upsert_tokens([persisted_token])
        return attempts

    def recover_abnormal_accounts(self) -> dict[str, int]:
        """对可自愈「异常」账号执行低频自动恢复：未过期先轻量探活，已过期再低频 OAuth 重登。"""
        now = datetime.now(timezone.utc)
        mono_now = time.monotonic()
        candidates: list[tuple[int, float, str, bool]] = []
        with self._lock:
            global_cooldown_active = mono_now < self._oauth_relogin_global_cooldown_until
            for account in self._accounts.values():
                if account.get("status") != "异常" or account.get("needs_relogin"):
                    continue
                if int(account.get("abnormal_recovery_attempts") or 0) >= self._ABNORMAL_RECOVERY_MAX_ATTEMPTS:
                    continue
                token = str(account.get("access_token") or "").strip()
                if not token:
                    continue
                anchor = (
                    self._parse_time(account.get("last_abnormal_recovery_at"))
                    or self._parse_time(account.get("last_oauth_relogin_error_at"))
                    or self._parse_time(account.get("last_refresh_error_at"))
                    or self._parse_time(account.get("last_invalid_at"))
                )
                if anchor is not None and (now - anchor).total_seconds() < self._ABNORMAL_RECOVERY_COOLDOWN_SECONDS:
                    continue
                remaining = self._token_expires_in(token)
                token_still_valid = remaining is None or remaining > 0
                has_oauth_creds = self._has_oauth_relogin_credentials(account)
                is_permanent = self._is_permanent_abnormal_error(account)
                if not token_still_valid:
                    if not has_oauth_creds or is_permanent or global_cooldown_active:
                        continue
                anchor_ts = anchor.timestamp() if anchor is not None else 0.0
                # 未过期可轻量探活的账号优先恢复
                priority = 0 if token_still_valid else 1
                candidates.append((priority, anchor_ts, token, token_still_valid))

        if not candidates:
            return {"recovered_probe": 0, "recovered_relogin": 0, "removed": 0, "failed": 0}

        candidates.sort(key=lambda item: (item[0], item[1]))
        recovered_probe = 0
        recovered_relogin = 0
        removed = 0
        failed = 0

        from services.openai_backend_api import InvalidAccessTokenError, OpenAIBackendAPI
        from services.protocol.conversation import is_tls_connection_error, is_upstream_403_error

        for _, _, target_token, token_still_valid in candidates[: self._ABNORMAL_RECOVERY_BATCH_SIZE]:
            resolved_token, account = self._get_account_for_token(target_token)
            if not account or account.get("status") != "异常" or account.get("needs_relogin"):
                continue
            current_token = str(account.get("access_token") or resolved_token or target_token)
            need_oauth_relogin = not token_still_valid

            if token_still_valid:
                try:
                    backend = OpenAIBackendAPI(current_token)
                    try:
                        info = backend.get_user_info()
                    finally:
                        backend.close()
                except InvalidAccessTokenError:
                    need_oauth_relogin = True
                except Exception as exc:
                    if is_upstream_403_error(exc) or is_tls_connection_error(str(exc)):
                        self._record_abnormal_recovery_attempt(current_token, increment_attempt=False)
                    else:
                        self._record_abnormal_recovery_attempt(current_token, increment_attempt=True)
                        failed += 1
                    continue
                else:
                    if info.pop("is_deactivated", False):
                        email = str(info.get("email") or account.get("email") or "").strip()
                        self.delete_accounts([current_token], quiet=True)
                        log_service.add(
                            LOG_TYPE_ACCOUNT,
                            "账号已停用-自动移除",
                            {
                                "source": "watcher:abnormal_recovery_probe",
                                "token": anonymize_token(current_token),
                                "email": email,
                                "error": "账号已被禁用 (is_deactivated)",
                            },
                        )
                        removed += 1
                        continue
                    info["invalid_count"] = 0
                    info["last_invalid_at"] = None
                    info["last_refresh_error"] = None
                    info["last_refresh_error_at"] = None
                    info["last_oauth_relogin_error"] = None
                    info["last_oauth_relogin_error_at"] = None
                    info["needs_relogin"] = False
                    info["needs_relogin_at"] = None
                    info["relogin_fail_count"] = 0
                    info["abnormal_recovery_attempts"] = 0
                    info["last_abnormal_recovery_at"] = None
                    self.update_account(current_token, info, quiet=True)
                    log_service.add(
                        LOG_TYPE_ACCOUNT,
                        "异常账号自动探活恢复",
                        {
                            "source": "watcher:abnormal_recovery_probe",
                            "token": anonymize_token(current_token),
                            "email": str(info.get("email") or account.get("email") or "").strip(),
                        },
                    )
                    recovered_probe += 1
                    continue

            if not need_oauth_relogin:
                continue

            if (
                not self._has_oauth_relogin_credentials(account)
                or self._is_permanent_abnormal_error(account)
                or time.monotonic() < self._oauth_relogin_global_cooldown_until
            ):
                self._record_abnormal_recovery_attempt(current_token, increment_attempt=True)
                failed += 1
                continue

            with self._lock:
                resolved_lock_token = self._resolve_access_token_locked(current_token)
                account_lock = self._token_refresh_locks.setdefault(resolved_lock_token, Lock())

            with account_lock:
                latest_token, latest_account = self._get_account_for_token(current_token)
                if not latest_account or latest_account.get("status") != "异常" or latest_account.get("needs_relogin"):
                    continue
                active_token = str(latest_account.get("access_token") or latest_token or current_token)
                ok, new_token, err_code, err_msg = self._attempt_oauth_relogin_locked(
                    active_token,
                    latest_account,
                    "watcher:abnormal_recovery",
                    respect_backoff=True,
                    acquire_timeout=5.0,
                )
                if ok and new_token:
                    recovered_relogin += 1
                    try:
                        self.fetch_remote_info(new_token, event="watcher:abnormal_recovery:post_relogin")
                    except Exception:
                        pass
                elif err_code == "account_deactivated":
                    removed += 1
                elif err_code == "relogin_rate_limited":
                    break
                elif err_code in {"relogin_backoff", "relogin_busy"} or is_tls_connection_error(err_msg):
                    self._record_abnormal_recovery_attempt(active_token, increment_attempt=False)
                else:
                    exhaust = err_code in {"invalid_credentials", "missing_totp_secret"}
                    self._record_abnormal_recovery_attempt(
                        active_token,
                        increment_attempt=True,
                        exhaust_attempts=exhaust,
                    )
                    failed += 1

        return {
            "recovered_probe": recovered_probe,
            "recovered_relogin": recovered_relogin,
            "removed": removed,
            "failed": failed,
        }

    def list_refresh_token_keepalive_tokens(self) -> list[str]:
        now = datetime.now(timezone.utc)
        due_items: list[tuple[datetime, str]] = []
        with self._lock:
            for account in self._accounts.values():
                due_at = self._refresh_token_keepalive_due_at(account, now)
                token = str(account.get("access_token") or "").strip()
                if due_at is not None and token:
                    due_items.append((due_at, token))
        due_items.sort(key=lambda item: item[0])
        return [token for _, token in due_items[: self._REFRESH_TOKEN_KEEPALIVE_BATCH_SIZE]]

    def keepalive_refresh_tokens(self, access_tokens: list[str]) -> dict[str, Any]:
        access_tokens = list(dict.fromkeys(token for token in access_tokens if token))
        if not access_tokens:
            return {"refreshed": 0, "errors": [], "items": self.list_accounts()}

        refreshed = 0
        errors = []
        for access_token in access_tokens:
            before = self.resolve_access_token(access_token)
            after = self.refresh_access_token(before, force=True, event="refresh_token_keepalive")
            account = self.get_account(after)
            if account and str(account.get("last_token_refresh_error") or "").strip():
                errors.append({
                    "token": anonymize_token(before),
                    "error": str(account.get("last_token_refresh_error") or "refresh token failed"),
                })
                continue
            if account:
                refreshed += 1

        return {
            "refreshed": refreshed,
            "errors": errors,
            "items": self.list_accounts(),
            "relogined": 0,
        }

    def list_tokens(self) -> list[str]:
        with self._lock:
            return list(self._accounts)

    def _list_ready_candidate_tokens(
            self,
            excluded_tokens: set[str] | None = None,
            plan_type: str | None = None,
            source_type: str | None = None,
            plan_types: set[str] | tuple[str, ...] | None = None,
            required_upload_quota: int = 0,
    ) -> list[str]:
        excluded = set(excluded_tokens or set())
        return [
            token
            for item in self._accounts.values()
            if self._is_image_account_available(item, required_upload_quota=required_upload_quota)
               and self._account_matches_plan_type(item, plan_type)
               and self._account_matches_any_plan_type(item, plan_types)
               and self._account_matches_source_type(item, source_type)
               and (token := item.get("access_token") or "")
               and token not in excluded
        ]

    def _list_available_candidate_tokens(
            self,
            excluded_tokens: set[str] | None = None,
            plan_type: str | None = None,
            source_type: str | None = None,
            plan_types: set[str] | tuple[str, ...] | None = None,
            required_upload_quota: int = 0,
    ) -> list[str]:
        max_concurrency = max(1, int(config.image_account_concurrency or 1))
        now = time.monotonic()
        return [
            token
            for token in self._list_ready_candidate_tokens(
                excluded_tokens,
                plan_type,
                source_type,
                plan_types,
                required_upload_quota=required_upload_quota,
            )
            if int(self._image_inflight.get(token, 0)) < max_concurrency
               and float(self._image_cooldown_until.get(token, 0.0)) <= now
        ]

    def has_ready_image_account(
            self,
            excluded_tokens: set[str] | None = None,
            plan_type: str | None = None,
            source_type: str | None = None,
            plan_types: set[str] | tuple[str, ...] | None = None,
            required_upload_quota: int = 0,
    ) -> bool:
        """检查排除指定账号后，号池中是否仍有其他就绪的生图候选账号。"""
        with self._lock:
            resolved_excluded: set[str] = set()
            for raw_token in excluded_tokens or ():
                if not raw_token:
                    continue
                resolved_excluded.add(raw_token)
                resolved_token = self._resolve_access_token_locked(raw_token)
                if resolved_token:
                    resolved_excluded.add(resolved_token)
            return bool(
                self._list_ready_candidate_tokens(
                    excluded_tokens=resolved_excluded,
                    plan_type=plan_type,
                    source_type=source_type,
                    plan_types=plan_types,
                    required_upload_quota=required_upload_quota,
                )
            )

    def _acquire_next_candidate_token(
            self,
            excluded_tokens: set[str] | None = None,
            plan_type: str | None = None,
            source_type: str | None = None,
            plan_types: set[str] | tuple[str, ...] | None = None,
            deadline: float | None = None,
            required_upload_quota: int = 0,
    ) -> str:
        with self._image_slot_condition:
            while True:
                if not self._list_ready_candidate_tokens(
                    excluded_tokens,
                    plan_type,
                    source_type,
                    plan_types,
                    required_upload_quota=required_upload_quota,
                ):
                    if required_upload_quota > 0:
                        raise RuntimeError(
                            f"no available {plan_type or source_type or ''} account with upload quota >= {required_upload_quota}".replace("  ", " ").strip()
                        )
                    raise RuntimeError(
                        f"no available {plan_type or source_type or ''} image quota".replace("  ", " ").strip()
                        if plan_type or source_type else "no available image quota"
                    )
                tokens = self._list_available_candidate_tokens(
                    excluded_tokens,
                    plan_type,
                    source_type,
                    plan_types,
                    required_upload_quota=required_upload_quota,
                )
                if tokens:
                    if required_upload_quota > 0:
                        # 先按近期连续失败次数升序，避免低上传额度的故障号因 best-fit 反复被选中
                        tokens.sort(
                            key=lambda tk: (
                                int(self._image_consecutive_fails.get(tk, 0)),
                                *self._upload_quota_sort_key(self._accounts.get(tk) or {}),
                                int(self._image_inflight.get(tk, 0)),
                            )
                        )
                        access_token = tokens[0]
                    else:
                        # 优先轮询无连续失败记录的健康账号，仅在全部退化时回退探测
                        healthy_tokens = [
                            tk for tk in tokens if int(self._image_consecutive_fails.get(tk, 0)) == 0
                        ]
                        candidate_pool = healthy_tokens or tokens
                        access_token = candidate_pool[self._index % len(candidate_pool)]
                        self._index += 1
                    self._image_inflight[access_token] = int(self._image_inflight.get(access_token, 0)) + 1
                    return access_token
                wait_secs = 1.0
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RuntimeError("等待可用生图账号超时（号池内账号均处于并发占用或冷却中）")
                    wait_secs = min(1.0, remaining)
                self._image_slot_condition.wait(timeout=wait_secs)

    def release_image_slot(self, access_token: str) -> None:
        if not access_token:
            return
        with self._image_slot_condition:
            access_token = self._resolve_access_token_locked(access_token)
            current_inflight = int(self._image_inflight.get(access_token, 0))
            if current_inflight <= 1:
                self._image_inflight.pop(access_token, None)
            else:
                self._image_inflight[access_token] = current_inflight - 1
            self._image_slot_condition.notify_all()

    def get_available_access_token(
            self,
            plan_type: str | None = None,
            source_type: str | None = None,
            plan_types: set[str] | tuple[str, ...] | None = None,
            deadline: float | None = None,
            required_upload_quota: int = 0,
            excluded_tokens: set[str] | None = None,
    ) -> str:
        """从候选池中获取一个可用的图片生图 token。

        基于本地缓存做初筛，然后通过 fetch_remote_info 做远程验证（token 有效性、配额等）。
        当携带参考图（required_upload_quota > 0）时，优先选用剩余上传额度最少但足够容纳本次请求的账号。
        """
        max_attempts = 20  # 防止无限循环
        attempted_tokens: set[str] = set()
        if excluded_tokens:
            with self._lock:
                for raw_token in excluded_tokens:
                    if not raw_token:
                        continue
                    attempted_tokens.add(raw_token)
                    resolved_token = self._resolve_access_token_locked(raw_token)
                    if resolved_token:
                        attempted_tokens.add(resolved_token)
        for _attempt in range(max_attempts):
            if deadline is not None and time.monotonic() >= deadline:
                raise RuntimeError("等待可用生图账号超时（已超出本次生图超时预算）")
            access_token = self._acquire_next_candidate_token(
                excluded_tokens=attempted_tokens,
                plan_type=plan_type,
                source_type=source_type,
                plan_types=plan_types,
                deadline=deadline,
                required_upload_quota=required_upload_quota,
            )
            attempted_tokens.add(access_token)
            try:
                account = self.fetch_remote_info(
                    access_token,
                    "get_available_access_token",
                    fast_fail_on_invalid=True,
                )
            except Exception:
                self.release_image_slot(access_token)
                continue
            # fetch_remote_info 内部可能因 token rotation 导致 access_token 变化，
            # 把新 token 也加入排除列表，防止重复尝试
            resolved = str((account or {}).get("access_token") or "")
            if resolved and resolved != access_token:
                attempted_tokens.add(resolved)
            if (
                    self._is_image_account_available(account or {}, required_upload_quota=required_upload_quota)
                    and self._account_matches_plan_type(account or {}, plan_type)
                    and self._account_matches_any_plan_type(account or {}, plan_types)
                    and self._account_matches_source_type(account or {}, source_type)
            ):
                return str((account or {}).get("access_token") or access_token)
            self.release_image_slot(access_token)
        raise RuntimeError(
            f"no available {plan_type or source_type or ''} image quota (tried {len(attempted_tokens)} tokens)".replace("  ", " ").strip()
            if plan_type or source_type else f"no available image quota (tried {len(attempted_tokens)} tokens)"
        )

    def get_text_access_token(
            self,
            excluded_tokens: set[str] | None = None,
            required_upload_quota: int = 0,
    ) -> str:
        excluded = set(excluded_tokens or set())
        now = datetime.now(timezone.utc)
        mono_now = time.monotonic()
        expired_to_recover: list[str] = []
        selected_token = ""
        for _ in range(5):
            with self._lock:
                if not expired_to_recover:
                    for account in self._accounts.values():
                        if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
                            continue
                        if self._is_unrefreshable_expired_account(account):
                            tok = str(account.get("access_token") or "").strip()
                            if tok:
                                expired_to_recover.append(tok)
                                if len(expired_to_recover) >= 5:
                                    break
                if required_upload_quota > 0:
                    candidate_accounts = [
                        account
                        for account in self._accounts.values()
                        if self._is_text_account_available(account, required_upload_quota, now)
                           and (token := account.get("access_token") or "")
                           and token not in excluded
                    ]
                    if not candidate_accounts:
                        selected_token = ""
                        break
                    ready_accounts = [
                        account
                        for account in candidate_accounts
                        if float(self._text_cooldown_until.get(account.get("access_token") or "", 0.0)) <= mono_now
                    ]
                    pool = ready_accounts or candidate_accounts
                    pool.sort(
                        key=lambda acc: (
                            int(self._text_consecutive_fails.get(acc.get("access_token") or "", 0)),
                            *self._upload_quota_sort_key(acc),
                        )
                    )
                    access_token = str(pool[0].get("access_token") or "")
                else:
                    candidates = [
                        token
                        for account in self._accounts.values()
                        if self._is_text_account_available(account, 0, now)
                           and (token := account.get("access_token") or "")
                           and token not in excluded
                    ]
                    if not candidates:
                        selected_token = ""
                        break
                    ready_candidates = [
                        tk for tk in candidates if float(self._text_cooldown_until.get(tk, 0.0)) <= mono_now
                    ]
                    active_candidates = ready_candidates or candidates
                    healthy_candidates = [
                        tk for tk in active_candidates if int(self._text_consecutive_fails.get(tk, 0)) == 0
                    ]
                    pool_tokens = healthy_candidates or active_candidates
                    access_token = pool_tokens[self._index % len(pool_tokens)]
                    self._index += 1
            refreshed = self.refresh_access_token(access_token, event="get_text_access_token") or access_token
            latest = self.get_account(refreshed)
            if latest and latest.get("needs_relogin"):
                # 预刷新发现会话吊销/过期并已交由后台重登时，当前请求立刻改选其他健康账号
                excluded.add(access_token)
                excluded.add(refreshed)
                continue
            selected_token = refreshed
            break
        if expired_to_recover:
            self._handle_expired_without_refresh_tokens(
                expired_to_recover,
                "get_text_access_token:expired_without_refresh_token",
            )
        return selected_token

    def get_access_token_by_email(self, email: str) -> str:
        """按邮箱查找原账号可用 token，供续轮询查询其所属 conversation_id。"""
        target = str(email or "").strip().lower()
        if not target:
            return ""
        matched_token = ""
        with self._lock:
            for account in self._accounts.values():
                if str(account.get("email") or "").strip().lower() != target:
                    continue
                if account.get("status") in {"禁用", "异常"}:
                    continue
                token = str(account.get("access_token") or "").strip()
                if token:
                    matched_token = token
                    break
        if not matched_token:
            return ""
        return self.refresh_access_token(matched_token, event="get_access_token_by_email") or matched_token

    def mark_text_used(self, access_token: str) -> None:
        if not access_token:
            return
        token_to_flush = ""
        now_mono = time.monotonic()
        with self._lock:
            access_token = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(access_token)
            if current is None:
                return
            next_item = dict(current)
            next_item["last_used_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            account = self._normalize_account(next_item)
            if account is None:
                return
            self._accounts[access_token] = account
            self._text_consecutive_fails.pop(access_token, None)
            self._text_cooldown_until.pop(access_token, None)
            # last_used_at 内存立即生效，持久化按单号 60 秒节流以消除高频对话写库风暴
            last_flush = float(self._last_text_used_flush.get(access_token, 0.0))
            if now_mono - last_flush >= 60.0:
                self._last_text_used_flush[access_token] = now_mono
                token_to_flush = access_token
        if token_to_flush:
            self._persist_upsert_tokens([token_to_flush])

    def mark_text_failed(self, access_token: str, *, cooldown_secs: float | None = None) -> None:
        """记录文本/带图对话账号失败并短暂冷却，避免低上传额度故障号因 best-fit 死锁。"""
        if not access_token:
            return
        cool = self._TEXT_FAIL_COOLDOWN_SECONDS if cooldown_secs is None else max(0.0, float(cooldown_secs))
        now_mono = time.monotonic()
        with self._lock:
            resolved = self._resolve_access_token_locked(access_token)
            if resolved not in self._accounts:
                return
            fails = int(self._text_consecutive_fails.get(resolved, 0)) + 1
            self._text_consecutive_fails[resolved] = fails
            if cool > 0:
                self._text_cooldown_until[resolved] = max(
                    float(self._text_cooldown_until.get(resolved, 0.0)),
                    now_mono + min(cool * fails, 300.0),
                )

    def remove_invalid_token(self, access_token: str, event: str, quiet: bool = False) -> bool:
        if not config.auto_remove_invalid_accounts:
            current = self.get_account(access_token)
            # 若账号已因 account_deactivated 被标记为禁用，避免被后续异常流程覆盖回「异常」
            if current and current.get("status") == "禁用":
                return False
            self.update_account(access_token, {"status": "异常", "quota": 0}, quiet=quiet)
            return False
        removed = bool(self.delete_accounts([access_token])["removed"])
        if removed:
            log_service.add(LOG_TYPE_ACCOUNT, "自动移除异常账号",
                            {"source": event, "token": anonymize_token(access_token)})
        elif access_token:
            self.update_account(access_token, {"status": "异常", "quota": 0}, quiet=quiet)
        return removed

    def get_account(self, access_token: str) -> dict | None:
        if not access_token:
            return None
        with self._lock:
            access_token = self._resolve_access_token_locked(access_token)
            account = self._accounts.get(access_token)
            return dict(account) if account else None

    def list_accounts(self) -> list[dict]:
        """返回所有账号的副本，并为每个账号附加当前图片在途数 image_inflight。

        image_inflight 为内存态并发计数(账号正在生成、尚未结束的图片数)。号池空闲时
        若某账号该值持续 > 0，说明其并发槽位泄漏、已被静默排除出调度，可借此在 UI 上诊断。
        """
        now = datetime.now(timezone.utc)
        with self._lock:
            result = []
            for item in self._accounts.values():
                account = self.sanitize_public_account(item)
                token = account.get("access_token") or ""
                account["image_inflight"] = int(self._image_inflight.get(token, 0))
                # 实时反映冷却到期后的三维度可用状态
                account["text_available"] = self._is_text_available(account, now)
                if not self._is_text_cooldown_active(account, now):
                    account["text_limited_until"] = None
                if not self._is_upload_cooldown_active(account, now):
                    account["upload_limited_until"] = None
                if not self._is_image_cooldown_active(account, now):
                    account["image_limited_until"] = None
                result.append(account)
            return result

    def _is_limited_account_due_for_refresh(self, account: dict, now: datetime, mono_now: float) -> bool:
        """判断受限账号是否已到恢复窗口，避免在冷却/重置时间之前反复请求 /backend-api/me。"""
        if account.get("status") in {"禁用", "异常"} or account.get("needs_relogin"):
            return False
        text_limited = not self._is_text_available(account, now)
        image_limited = self._effective_image_quota(account, now) <= 0
        upload_limited = self._effective_upload_quota(account, now) == 0
        status_limited = account.get("status") == "限流"
        if not (status_limited or text_limited or image_limited or upload_limited):
            return False

        # 本地冷却已过但状态仍停留在“限流”的账号优先触发一次远程刷新同步
        if status_limited and self._derive_status(account, now) != "限流":
            return True

        token = str(account.get("access_token") or "").strip()
        last_probe = float(self._watcher_limited_probe_at.get(token, 0.0))
        recently_probed = last_probe > 0 and (mono_now - last_probe) < self._WATCHER_LIMITED_NO_RESET_REPROBE_SECONDS

        if text_limited and not self._is_text_cooldown_active(account, now):
            if not recently_probed:
                return True

        if image_limited and not self._is_image_cooldown_active(account, now):
            _, image_reset_after = self._extract_feature_limit_from_progress(account.get("limits_progress"), "image_gen")
            if image_reset_after:
                image_reset_dt = self._parse_time(image_reset_after)
            else:
                restore_at = account.get("restore_at")
                upload_restore_at = account.get("upload_restore_at")
                if restore_at and (not upload_limited or restore_at != upload_restore_at):
                    image_reset_dt = self._parse_time(restore_at)
                else:
                    image_reset_dt = None
            if (image_reset_dt is None or image_reset_dt <= now) and not recently_probed:
                return True

        if upload_limited and not self._is_upload_cooldown_active(account, now):
            _, progress_upload_reset = self._extract_feature_limit_from_progress(account.get("limits_progress"), "file_upload")
            upload_reset_dt = self._parse_time(account.get("upload_restore_at") or progress_upload_reset)
            if (upload_reset_dt is None or upload_reset_dt <= now) and not recently_probed:
                return True

        return False

    def mark_watcher_limited_probed(self, access_tokens: list[str]) -> None:
        """记录后台巡检已探测过限流账号，防止无重置时间的 0 额度账号每轮重复探活。"""
        now_mono = time.monotonic()
        with self._lock:
            for token in access_tokens:
                if not token:
                    continue
                resolved = self._resolve_access_token_locked(token)
                if resolved in self._accounts:
                    self._watcher_limited_probe_at[resolved] = now_mono

    def list_limited_tokens(self, *, due_only: bool = False, limit: int | None = None) -> list[str]:
        now = datetime.now(timezone.utc)
        mono_now = time.monotonic()
        candidates: list[tuple[float, str]] = []
        with self._lock:
            for item in self._accounts.values():
                if item.get("status") in {"禁用", "异常"}:
                    continue
                token = str(item.get("access_token") or "").strip()
                if not token:
                    continue
                if due_only:
                    if not self._is_limited_account_due_for_refresh(item, now, mono_now):
                        continue
                else:
                    if not (
                        item.get("status") == "限流"
                        or self._effective_image_quota(item, now) <= 0
                        or self._effective_upload_quota(item, now) == 0
                        or not self._is_text_available(item, now)
                    ):
                        continue
                candidates.append((float(self._watcher_limited_probe_at.get(token, 0.0)), token))
        if due_only:
            # 优先探测从未探测或距上次探测最久的账号，防止大批量到期时饿死
            candidates.sort(key=lambda pair: pair[0])
        tokens = [token for _, token in candidates]
        if limit is not None and limit > 0:
            return tokens[:limit]
        return tokens

    def list_normal_tokens(self) -> list[str]:
        with self._lock:
            return [
                token
                for item in self._accounts.values()
                if item.get("status") == "正常"
                   and (token := item.get("access_token") or "")
            ]

    @staticmethod
    def _account_payload_token(item: dict) -> str:
        return str(item.get("access_token") or item.get("accessToken") or "").strip()

    @staticmethod
    def _prepare_account_payload(item: dict) -> dict | None:
        if not isinstance(item, dict):
            return None
        access_token = AccountService._account_payload_token(item)
        if not access_token:
            return None
        payload = dict(item)
        payload.pop("accessToken", None)
        payload["access_token"] = access_token
        # CPA/Codex 导出文件里的 `type=codex` 是导出格式，不是号池套餐类型。
        if str(payload.get("type") or "").strip().lower() == "codex":
            payload["export_type"] = "codex"
            payload["source_type"] = "codex"
            payload.pop("type", None)
        if str(payload.get("export_type") or "").strip().lower() == "codex":
            payload["source_type"] = "codex"
        if payload.get("plan_type") and not payload.get("type"):
            payload["type"] = str(payload.get("plan_type") or "").strip()
        return payload

    def add_account_items(self, items: list[dict]) -> dict:
        payloads = [
            payload
            for item in items
            if (payload := self._prepare_account_payload(item)) is not None
        ]
        return self._add_account_payloads(payloads)

    def add_accounts(self, tokens: list[str], source_type: str = "web") -> dict:
        tokens = list(dict.fromkeys(token for token in tokens if token))
        if not tokens:
            return {"added": 0, "updated": 0, "skipped": 0, "items": self.list_accounts()}
        return self._add_account_payloads([
            {"access_token": token, "source_type": self._normalize_source_type(source_type)}
            for token in tokens
        ])

    def _add_account_payloads(self, payloads: list[dict]) -> dict:
        valid_payloads = [
            payload
            for payload in payloads
            if isinstance(payload, dict) and self._account_payload_token(payload)
        ]
        if not valid_payloads:
            return {"added": 0, "updated": 0, "skipped": 0, "items": self.list_accounts()}

        # 同一导入批次内先按 access_token 与账号唯一身份（uid/email/sub）归并，后出现的记录更新前者
        batch_items: list[dict] = []
        batch_key_to_idx: dict[str, int] = {}
        batch_superseded_tokens: dict[str, str] = {}
        for payload in valid_payloads:
            access_token = self._account_payload_token(payload)
            lookup_keys = {f"tok:{access_token}", *extract_account_identity_tokens(payload)}
            matched_indices = sorted({batch_key_to_idx[k] for k in lookup_keys if k in batch_key_to_idx})
            if not matched_indices:
                idx = len(batch_items)
                batch_items.append({**payload, "access_token": access_token})
                for k in lookup_keys:
                    batch_key_to_idx[k] = idx
            else:
                primary_idx = matched_indices[0]
                merged_existing = batch_items[primary_idx]
                for extra_idx in matched_indices[1:]:
                    extra_item = batch_items[extra_idx]
                    extra_tok = self._account_payload_token(extra_item)
                    if extra_tok and extra_tok != access_token:
                        batch_superseded_tokens[extra_tok] = access_token
                    merged_existing = merge_imported_account(merged_existing, extra_item)
                    batch_items[extra_idx] = {}
                prev_tok = self._account_payload_token(merged_existing)
                if prev_tok and prev_tok != access_token:
                    batch_superseded_tokens[prev_tok] = access_token
                merged_payload = merge_imported_account(
                    merged_existing,
                    {**payload, "access_token": access_token},
                )
                batch_items[primary_idx] = merged_payload
                for k, v in list(batch_key_to_idx.items()):
                    if v in matched_indices:
                        batch_key_to_idx[k] = primary_idx
                for k in {f"tok:{access_token}", *extract_account_identity_tokens(merged_payload)}:
                    batch_key_to_idx[k] = primary_idx

        deduped_payloads = [item for item in batch_items if item]
        if not deduped_payloads:
            return {"added": 0, "updated": 0, "skipped": 0, "items": self.list_accounts()}

        upsert_tokens: list[str] = []
        replaced_pairs: list[tuple[str, str]] = []
        deleted_tokens: list[str] = []
        with self._image_slot_condition:
            # 单次构建号池身份倒排索引，避免批量导入时重复扫描与 JWT 解码
            identity_index: dict[str, set[str]] = {}
            for existing_tok, existing_acc in self._accounts.items():
                for id_tok in extract_account_identity_tokens(existing_acc):
                    identity_index.setdefault(id_tok, set()).add(existing_tok)

            added = 0
            updated = 0
            for payload in deduped_payloads:
                access_token = self._account_payload_token(payload)
                if not access_token:
                    continue

                matched_tokens: list[str] = []
                resolved_tok = self._resolve_access_token_locked(access_token)
                if resolved_tok in self._accounts:
                    matched_tokens.append(resolved_tok)
                for id_tok in extract_account_identity_tokens(payload):
                    for candidate_tok in identity_index.get(id_tok, ()):
                        if candidate_tok in self._accounts and candidate_tok not in matched_tokens:
                            matched_tokens.append(candidate_tok)

                if not matched_tokens:
                    added += 1
                    self._cumulative_total += 1
                    self._save_cumulative_total()
                    incoming = dict(payload)
                    if not incoming.get("created_at"):
                        incoming.pop("created_at", None)
                    account = self._normalize_account(
                        {
                            "created_at": self._now(),
                            **incoming,
                            "access_token": access_token,
                            "type": str(incoming.get("type") or "free"),
                        }
                    )
                    if account is None:
                        continue
                    self._accounts[access_token] = account
                    for id_tok in extract_account_identity_tokens(account):
                        identity_index.setdefault(id_tok, set()).add(access_token)
                    upsert_tokens.append(access_token)
                else:
                    updated += 1
                    existing_records = [self._accounts[tk] for tk in matched_tokens]
                    existing_base = (
                        existing_records[0]
                        if len(existing_records) == 1
                        else merge_duplicate_accounts(existing_records)
                    )
                    merged_raw = merge_imported_account(existing_base, payload)
                    account = self._normalize_account(
                        {
                            **merged_raw,
                            "access_token": access_token,
                            "type": str(merged_raw.get("type") or existing_base.get("type") or "free"),
                        }
                    )
                    if account is None:
                        continue

                    for old_tok in matched_tokens:
                        old_acc = self._accounts.get(old_tok)
                        if old_acc is not None:
                            for old_id in extract_account_identity_tokens(old_acc):
                                bucket = identity_index.get(old_id)
                                if bucket is not None:
                                    bucket.discard(old_tok)
                        if old_tok != access_token:
                            self._accounts.pop(old_tok, None)
                            self._migrate_runtime_token_state_locked(
                                old_tok,
                                access_token,
                                clear_penalties=(account.get("status") == "正常"),
                            )

                    if account.get("status") == "正常":
                        self._image_cooldown_until.pop(access_token, None)
                        self._image_consecutive_fails.pop(access_token, None)

                    self._accounts[access_token] = account
                    for id_tok in extract_account_identity_tokens(account):
                        identity_index.setdefault(id_tok, set()).add(access_token)

                    old_non_matching = [tk for tk in matched_tokens if tk != access_token]
                    if old_non_matching:
                        replaced_pairs.append((old_non_matching[0], access_token))
                        for extra_old in old_non_matching[1:]:
                            deleted_tokens.append(extra_old)
                    else:
                        upsert_tokens.append(access_token)

            for superseded_tok, final_tok in batch_superseded_tokens.items():
                resolved_final = self._resolve_access_token_locked(final_tok)
                if superseded_tok != resolved_final and resolved_final in self._accounts:
                    self._token_aliases[superseded_tok] = resolved_final

            self._check_account_alert_locked()
            self._image_slot_condition.notify_all()
            items = [self.sanitize_public_account(item) for item in self._accounts.values()]

        self._persist_account_mutations(
            replacements=replaced_pairs,
            upserts=upsert_tokens,
            deletes=deleted_tokens,
        )
        log_service.add(
            LOG_TYPE_ACCOUNT,
            f"新增 {added} 个账号，更新 {updated} 个",
            {"added": added, "updated": updated, "skipped": updated},
        )
        return {"added": added, "updated": updated, "skipped": updated, "items": items}

    def delete_accounts(self, tokens: list[str], *, quiet: bool = False) -> dict:
        target_set = set(token for token in tokens if token)
        if not target_set:
            return {"removed": 0, "items": self.list_accounts()}
        deleted_tokens: list[str] = []
        with self._image_slot_condition:
            target_set = {self._resolve_access_token_locked(token) for token in target_set if token}
            removed = sum(self._accounts.pop(token, None) is not None for token in target_set)
            for token in target_set:
                self._image_inflight.pop(token, None)
                self._image_cooldown_until.pop(token, None)
                self._image_consecutive_fails.pop(token, None)
                self._text_cooldown_until.pop(token, None)
                self._text_consecutive_fails.pop(token, None)
                self._last_text_used_flush.pop(token, None)
                self._watcher_limited_probe_at.pop(token, None)
                self._token_refresh_locks.pop(token, None)
            self._token_aliases = {
                old: new
                for old, new in self._token_aliases.items()
                if old not in target_set and new not in target_set
            }
            if removed:
                if self._accounts:
                    self._index %= len(self._accounts)
                else:
                    self._index = 0
                deleted_tokens = list(target_set)
                self._check_account_alert_locked()
                self._image_slot_condition.notify_all()
            items = [dict(item) for item in self._accounts.values()]
        if deleted_tokens:
            self._persist_delete_tokens(deleted_tokens)
            if not quiet:
                log_service.add(LOG_TYPE_ACCOUNT, f"删除 {removed} 个账号", {"removed": removed})
        return {"removed": removed, "items": items}

    def update_account(
        self,
        access_token: str,
        updates: dict,
        quiet: bool = False,
        *,
        log_only_status_change: bool = False,
        persist: bool = True,
    ) -> dict | None:
        if not access_token:
            return None
        removed_rate_limited = False
        changed = False
        status_changed = False
        merged_duplicate_tokens: list[str] = []
        result_account: dict | None = None
        with self._image_slot_condition:
            access_token = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(access_token)
            if current is None:
                return None
            account = self._normalize_account({**current, **updates, "access_token": access_token})
            if account is None:
                return None
            if account.get("status") == "限流" and config.auto_remove_rate_limited_accounts:
                self._accounts.pop(access_token, None)
                self._image_inflight.pop(access_token, None)
                self._image_cooldown_until.pop(access_token, None)
                self._image_consecutive_fails.pop(access_token, None)
                self._last_text_used_flush.pop(access_token, None)
                self._watcher_limited_probe_at.pop(access_token, None)
                self._token_refresh_locks.pop(access_token, None)
                self._check_account_alert_locked()
                self._image_slot_condition.notify_all()
                removed_rate_limited = True
            else:
                # 若本次更新补全或变更了身份字段，检查并合并号池中同身份的已有记录（防非 JWT 令牌在刷新后产生重复）
                identity_changed = (
                    account.get("email") != current.get("email")
                    or account.get("user_id") != current.get("user_id")
                )
                if identity_changed:
                    account_ids = extract_account_identity_tokens(account)
                    if account_ids:
                        for other_tok, other_acc in list(self._accounts.items()):
                            if other_tok == access_token:
                                continue
                            if account_ids & extract_account_identity_tokens(other_acc):
                                merged_duplicate_tokens.append(other_tok)

                if merged_duplicate_tokens:
                    other_records = [self._accounts[tk] for tk in merged_duplicate_tokens]
                    merged_others = merge_duplicate_accounts(other_records)
                    combined = merge_imported_account(merged_others, account)
                    # 合并统计计数并保留最早创建时间与最近使用时间
                    combined["success"] = int(account.get("success") or 0) + int(merged_others.get("success") or 0)
                    combined["fail"] = int(account.get("fail") or 0) + int(merged_others.get("fail") or 0)
                    cur_created = self._parse_time(account.get("created_at"))
                    oth_created = self._parse_time(merged_others.get("created_at"))
                    if cur_created and (not oth_created or cur_created < oth_created):
                        combined["created_at"] = account.get("created_at")
                    cur_used = self._parse_time(account.get("last_used_at"))
                    oth_used = self._parse_time(merged_others.get("last_used_at"))
                    if oth_used and (not cur_used or oth_used > cur_used):
                        combined["last_used_at"] = merged_others.get("last_used_at")
                    normalized_combined = self._normalize_account({**combined, "access_token": access_token})
                    if normalized_combined is not None:
                        account = normalized_combined
                    for other_tok in merged_duplicate_tokens:
                        self._accounts.pop(other_tok, None)
                        self._migrate_runtime_token_state_locked(other_tok, access_token)
                    self._image_slot_condition.notify_all()

                # 字段完全未变化且未合并重复记录时直接返回，避免无意义的写库与刷屏日志
                if not merged_duplicate_tokens and account == current:
                    return dict(account)
                changed = True
                status_changed = current.get("status") != account.get("status")
                if status_changed and account.get("status") == "正常":
                    self._image_consecutive_fails.pop(access_token, None)
                    self._image_cooldown_until.pop(access_token, None)
                    self._image_slot_condition.notify_all()
                self._accounts[access_token] = account
                self._check_account_alert_locked()
                result_account = dict(account)

        if removed_rate_limited:
            if persist:
                self._persist_delete_tokens([access_token])
            log_service.add(LOG_TYPE_ACCOUNT, "自动移除限流账号", {"token": anonymize_token(access_token)})
            return None
        if changed and result_account is not None:
            if persist:
                if merged_duplicate_tokens:
                    self._persist_account_mutations(
                        replacements=[(merged_duplicate_tokens[0], access_token)],
                        deletes=merged_duplicate_tokens[1:],
                    )
                else:
                    self._persist_upsert_tokens([access_token])
            if merged_duplicate_tokens:
                log_service.add(
                    LOG_TYPE_ACCOUNT,
                    f"刷新信息时自动合并 {len(merged_duplicate_tokens)} 条同身份重复账号",
                    {
                        "token": anonymize_token(access_token),
                        "email": result_account.get("email"),
                        "merged": len(merged_duplicate_tokens),
                    },
                )
            if not quiet and (not log_only_status_change or status_changed):
                log_service.add(
                    LOG_TYPE_ACCOUNT,
                    "更新账号",
                    {"token": anonymize_token(access_token), "status": result_account.get("status")},
                )
        return result_account

    def _record_refresh_success(self, access_token: str) -> None:
        with self._lock:
            access_token = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(access_token)
            if current is None:
                return
            next_item = dict(current)
            next_item["invalid_count"] = 0
            next_item["last_invalid_at"] = None
            next_item["last_refresh_error"] = None
            next_item["last_refresh_error_at"] = None
            account = self._normalize_account(next_item)
            if account is not None:
                self._accounts[access_token] = account

    def _should_defer_invalid_token(self, account: dict | None, now: datetime) -> bool:
        if not isinstance(account, dict):
            return False
        created_at = self._parse_time(account.get("created_at"))
        if created_at is not None and (now - created_at).total_seconds() < self._NEW_ACCOUNT_INVALID_GRACE_SECONDS:
            return True
        last_invalid_at = self._parse_time(account.get("last_invalid_at"))
        invalid_count = int(account.get("invalid_count") or 0)
        if invalid_count <= 1:
            return True
        if last_invalid_at is not None and (now - last_invalid_at).total_seconds() < self._INVALID_CONFIRM_SECONDS:
            return True
        return False

    def _record_invalid_token_seen(
        self,
        access_token: str,
        event: str,
        error: str,
        defer_invalid_removal: bool = True,
    ) -> bool:
        now = datetime.now(timezone.utc)
        persisted_token = ""
        should_defer = False
        with self._lock:
            access_token = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(access_token)
            if current is None:
                return True
            should_defer = defer_invalid_removal and self._should_defer_invalid_token(current, now)
            next_item = dict(current)
            next_item["invalid_count"] = int(next_item.get("invalid_count") or 0) + 1
            next_item["last_invalid_at"] = now.isoformat()
            next_item["last_refresh_error"] = str(error or "invalid access token")
            next_item["last_refresh_error_at"] = now.isoformat()
            account = self._normalize_account(next_item)
            if account is not None:
                self._accounts[access_token] = account
                persisted_token = access_token
        if persisted_token:
            self._persist_upsert_tokens([persisted_token])
        if should_defer:
            log_service.add(
                LOG_TYPE_ACCOUNT,
                "暂缓标记异常账号",
                {"source": event, "token": anonymize_token(access_token), "error": str(error or "")},
            )
            return False
        return True

    def consume_upload_quota(self, access_token: str, count: int) -> dict | None:
        """扣减账号文件上传额度；仅影响上传维度，不阻塞文本和生图。"""
        if not access_token or count <= 0:
            return None
        removed_rate_limited = False
        result_account: dict | None = None
        with self._lock:
            access_token = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(access_token)
            if current is None:
                return None
            current_upload_quota = self._effective_upload_quota(current)
            if current_upload_quota is None:
                return dict(current)
            next_item = dict(current)
            next_quota = max(0, current_upload_quota - int(count))
            next_item["upload_quota"] = next_quota
            next_item["limits_progress"] = self._sync_upload_limit_in_progress(
                next_item.get("limits_progress"),
                next_quota,
                next_item.get("upload_restore_at"),
            )
            if next_quota == 0:
                fallback_until = (datetime.now(timezone.utc) + timedelta(hours=self._UPLOAD_LIMIT_COOLDOWN_HOURS)).isoformat()
                restore_target = next_item.get("upload_restore_at") or fallback_until
                next_item["upload_restore_at"] = restore_target
                if not next_item.get("restore_at") or restore_target > str(next_item.get("restore_at")):
                    next_item["restore_at"] = restore_target
            next_item["status"] = self._derive_status(next_item)
            account = self._normalize_account(next_item)
            if account is None:
                return None
            if account.get("status") == "限流" and config.auto_remove_rate_limited_accounts:
                self._accounts.pop(access_token, None)
                self._image_inflight.pop(access_token, None)
                self._image_cooldown_until.pop(access_token, None)
                self._image_consecutive_fails.pop(access_token, None)
                self._last_text_used_flush.pop(access_token, None)
                self._watcher_limited_probe_at.pop(access_token, None)
                self._token_refresh_locks.pop(access_token, None)
                self._check_account_alert_locked()
                removed_rate_limited = True
            else:
                self._accounts[access_token] = account
                self._check_account_alert_locked()
                result_account = dict(account)
        if removed_rate_limited:
            self._persist_delete_tokens([access_token])
            log_service.add(LOG_TYPE_ACCOUNT, "自动移除限流账号", {"token": anonymize_token(access_token)})
            return None
        if result_account is not None:
            self._persist_upsert_tokens([access_token])
        return result_account

    def mark_upload_rate_limited(
        self,
        access_token: str,
        reason: str = "",
        cooldown_hours: int | None = None,
    ) -> dict | None:
        """账号触发上游文件上传限额异常时，仅将上传额度置 0 并冷却 24 小时。"""
        if not access_token:
            return None
        hours = max(1, int(cooldown_hours if cooldown_hours is not None else self._UPLOAD_LIMIT_COOLDOWN_HOURS))
        until_iso = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
        removed_rate_limited = False
        account_email = None
        result_account: dict | None = None
        with self._lock:
            access_token = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(access_token)
            if current is None:
                return None
            next_item = dict(current)
            next_item["upload_quota"] = 0
            next_item["upload_limited_until"] = until_iso
            next_item["upload_restore_at"] = until_iso
            if not next_item.get("restore_at") or until_iso > str(next_item.get("restore_at")):
                next_item["restore_at"] = until_iso
            next_item["limits_progress"] = self._sync_upload_limit_in_progress(
                next_item.get("limits_progress"),
                0,
                until_iso,
            )
            next_item["status"] = self._derive_status(next_item)
            account = self._normalize_account(next_item)
            if account is None:
                return None
            account_email = account.get("email")
            if config.auto_remove_rate_limited_accounts:
                self._accounts.pop(access_token, None)
                self._image_inflight.pop(access_token, None)
                self._image_cooldown_until.pop(access_token, None)
                self._image_consecutive_fails.pop(access_token, None)
                self._last_text_used_flush.pop(access_token, None)
                self._watcher_limited_probe_at.pop(access_token, None)
                self._token_refresh_locks.pop(access_token, None)
                self._check_account_alert_locked()
                removed_rate_limited = True
            else:
                self._accounts[access_token] = account
                self._check_account_alert_locked()
                result_account = dict(account)
        if removed_rate_limited:
            self._persist_delete_tokens([access_token])
            log_service.add(
                LOG_TYPE_ACCOUNT,
                "文件上传限流自动移除账号",
                {"token": anonymize_token(access_token), "email": account_email, "reason": reason[:200]},
            )
            return None
        if result_account is not None:
            self._persist_upsert_tokens([access_token])
            log_service.add(
                LOG_TYPE_ACCOUNT,
                f"账号触发文件上传限流，静置 {hours} 小时",
                {
                    "token": anonymize_token(access_token),
                    "email": account_email,
                    "restore_at": until_iso,
                    "reason": reason[:200],
                },
            )
        return result_account

    def mark_text_rate_limited(
        self,
        access_token: str,
        reason: str = "",
        cooldown_hours: int | None = None,
    ) -> dict | None:
        """账号触发文本对话 429 时，将文本对话置为不可用并独立冷却 24 小时。"""
        if not access_token:
            return None
        hours = max(1, int(cooldown_hours if cooldown_hours is not None else self._TEXT_LIMIT_COOLDOWN_HOURS))
        until_iso = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
        removed_rate_limited = False
        account_email = None
        result_account: dict | None = None
        with self._lock:
            access_token = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(access_token)
            if current is None:
                return None
            next_item = dict(current)
            next_item["text_available"] = False
            next_item["text_limited_until"] = until_iso
            next_item["status"] = self._derive_status(next_item)
            account = self._normalize_account(next_item)
            if account is None:
                return None
            account_email = account.get("email")
            if account.get("status") == "限流" and config.auto_remove_rate_limited_accounts:
                self._accounts.pop(access_token, None)
                self._image_inflight.pop(access_token, None)
                self._image_cooldown_until.pop(access_token, None)
                self._image_consecutive_fails.pop(access_token, None)
                self._last_text_used_flush.pop(access_token, None)
                self._watcher_limited_probe_at.pop(access_token, None)
                self._token_refresh_locks.pop(access_token, None)
                self._check_account_alert_locked()
                removed_rate_limited = True
            else:
                self._accounts[access_token] = account
                self._check_account_alert_locked()
                result_account = dict(account)
        if removed_rate_limited:
            self._persist_delete_tokens([access_token])
            log_service.add(
                LOG_TYPE_ACCOUNT,
                "文本对话限流自动移除账号",
                {"token": anonymize_token(access_token), "email": account_email, "reason": reason[:200]},
            )
            return None
        if result_account is not None:
            self._persist_upsert_tokens([access_token])
            log_service.add(
                LOG_TYPE_ACCOUNT,
                f"账号触发文本对话 429，静置 {hours} 小时",
                {
                    "token": anonymize_token(access_token),
                    "email": account_email,
                    "text_limited_until": until_iso,
                    "reason": reason[:200],
                },
            )
        return result_account

    def mark_image_rate_limited(
        self,
        access_token: str,
        reason: str = "",
        cooldown_hours: int | None = None,
    ) -> dict | None:
        """账号触发非并发生图 429 时，仅将生图额度置 0 并独立冷却 24 小时。"""
        if not access_token:
            return None
        hours = max(1, int(cooldown_hours if cooldown_hours is not None else self._IMAGE_LIMIT_COOLDOWN_HOURS))
        until_iso = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
        removed_rate_limited = False
        account_email = None
        result_account: dict | None = None
        with self._image_slot_condition:
            access_token = self._resolve_access_token_locked(access_token)
            current = self._accounts.get(access_token)
            if current is None:
                return None
            next_item = dict(current)
            next_item["quota"] = 0
            next_item["image_limited_until"] = until_iso
            if not next_item.get("restore_at") or until_iso > str(next_item.get("restore_at")):
                next_item["restore_at"] = until_iso
            next_item["limits_progress"] = self._sync_feature_limit_in_progress(
                next_item.get("limits_progress"),
                "image_gen",
                0,
                until_iso,
            )
            next_item["status"] = self._derive_status(next_item)
            account = self._normalize_account(next_item)
            if account is None:
                return None
            account_email = account.get("email")
            if account.get("status") == "限流" and config.auto_remove_rate_limited_accounts:
                self._accounts.pop(access_token, None)
                self._image_inflight.pop(access_token, None)
                self._image_cooldown_until.pop(access_token, None)
                self._image_consecutive_fails.pop(access_token, None)
                self._last_text_used_flush.pop(access_token, None)
                self._watcher_limited_probe_at.pop(access_token, None)
                self._token_refresh_locks.pop(access_token, None)
                self._check_account_alert_locked()
                self._image_slot_condition.notify_all()
                removed_rate_limited = True
            else:
                self._accounts[access_token] = account
                self._check_account_alert_locked()
                self._image_slot_condition.notify_all()
                result_account = dict(account)
        if removed_rate_limited:
            self._persist_delete_tokens([access_token])
            log_service.add(
                LOG_TYPE_ACCOUNT,
                "生图限流自动移除账号",
                {"token": anonymize_token(access_token), "email": account_email, "reason": reason[:200]},
            )
            return None
        if result_account is not None:
            self._persist_upsert_tokens([access_token])
            log_service.add(
                LOG_TYPE_ACCOUNT,
                f"账号触发生图限流，静置 {hours} 小时",
                {
                    "token": anonymize_token(access_token),
                    "email": account_email,
                    "image_limited_until": until_iso,
                    "reason": reason[:200],
                },
            )
        return result_account

    def mark_image_result(
        self,
        access_token: str,
        success: bool,
        cooldown_secs: float = 0.0,
        upload_count: int = 0,
        penalize: bool = True,
    ) -> dict | None:
        if not access_token:
            return None
        removed_rate_limited = False
        result_account: dict | None = None
        with self._image_slot_condition:
            access_token = self._resolve_access_token_locked(access_token)
            current_inflight = int(self._image_inflight.get(access_token, 0))
            if current_inflight <= 1:
                self._image_inflight.pop(access_token, None)
            else:
                self._image_inflight[access_token] = current_inflight - 1
            if success:
                self._image_consecutive_fails.pop(access_token, None)
                if cooldown_secs > 0:
                    self._image_cooldown_until[access_token] = max(
                        float(self._image_cooldown_until.get(access_token, 0.0)),
                        time.monotonic() + float(cooldown_secs),
                    )
            else:
                # 连续失败触发指数退避冷却（最高 30 分钟），阻止坏号反复吸干重试机会
                effective_cooldown = max(0.0, float(cooldown_secs or 0.0))
                if penalize:
                    consecutive_fails = int(self._image_consecutive_fails.get(access_token, 0)) + 1
                    self._image_consecutive_fails[access_token] = consecutive_fails
                    if effective_cooldown > 0:
                        effective_cooldown = min(1800.0, effective_cooldown * (3 ** (consecutive_fails - 1)))
                    elif consecutive_fails >= 2:
                        effective_cooldown = min(1800.0, 60.0 * (3 ** (consecutive_fails - 2)))
                if effective_cooldown > 0:
                    self._image_cooldown_until[access_token] = max(
                        float(self._image_cooldown_until.get(access_token, 0.0)),
                        time.monotonic() + effective_cooldown,
                    )
            self._image_slot_condition.notify_all()
            current = self._accounts.get(access_token)
            if current is None:
                return None
            next_item = dict(current)
            next_item["last_used_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            if success:
                prev_quota = max(0, int(next_item.get("quota") or 0))
                next_item["success"] = int(next_item.get("success") or 0) + 1
                next_item["quota"] = max(0, prev_quota - 1)
                if prev_quota > 0 and next_item["quota"] == 0:
                    # 刚耗尽生图额度时清除旧探测记录，让下一轮巡检拉取上游真实的 reset_after
                    self._watcher_limited_probe_at.pop(access_token, None)
                upload_exhausted = False
                if upload_count > 0:
                    cur_upload = self._effective_upload_quota(next_item)
                    if cur_upload is not None:
                        next_upload = max(0, cur_upload - int(upload_count))
                        next_item["upload_quota"] = next_upload
                        next_item["limits_progress"] = self._sync_upload_limit_in_progress(
                            next_item.get("limits_progress"),
                            next_upload,
                            next_item.get("upload_restore_at"),
                        )
                        upload_exhausted = next_upload == 0
                if upload_exhausted:
                    fallback_until = (datetime.now(timezone.utc) + timedelta(hours=self._UPLOAD_LIMIT_COOLDOWN_HOURS)).isoformat()
                    restore_target = next_item.get("upload_restore_at") or fallback_until
                    next_item["upload_restore_at"] = restore_target
                    if not next_item.get("restore_at") or restore_target > str(next_item.get("restore_at")):
                        next_item["restore_at"] = restore_target
                next_item["status"] = self._derive_status(next_item)
            else:
                next_item["fail"] = int(next_item.get("fail") or 0) + 1
            account = self._normalize_account(next_item)
            if account is None:
                return None
            if account.get("status") == "限流" and config.auto_remove_rate_limited_accounts:
                self._accounts.pop(access_token, None)
                self._image_inflight.pop(access_token, None)
                self._image_cooldown_until.pop(access_token, None)
                self._image_consecutive_fails.pop(access_token, None)
                self._last_text_used_flush.pop(access_token, None)
                self._watcher_limited_probe_at.pop(access_token, None)
                self._token_refresh_locks.pop(access_token, None)
                self._check_account_alert_locked()
                removed_rate_limited = True
            else:
                self._accounts[access_token] = account
                self._check_account_alert_locked()
                result_account = dict(account)
        if removed_rate_limited:
            self._persist_delete_tokens([access_token])
            log_service.add(LOG_TYPE_ACCOUNT, "自动移除限流账号", {"token": anonymize_token(access_token)})
            return None
        if result_account is not None:
            self._persist_upsert_tokens([access_token])
        return result_account

    def fetch_remote_info(
        self,
        access_token: str,
        event: str = "fetch_remote_info",
        defer_invalid_removal: bool = True,
        *,
        persist: bool = True,
        fast_fail_on_invalid: bool = False,
    ) -> dict[str, Any] | None:
        if not access_token:
            raise ValueError("access_token is required")

        from services.openai_backend_api import InvalidAccessTokenError, OpenAIBackendAPI

        active_token = self.refresh_access_token(access_token, event=f"{event}:preflight") or access_token
        if fast_fail_on_invalid:
            preflight_account = self.get_account(active_token)
            if preflight_account and preflight_account.get("needs_relogin"):
                raise InvalidAccessTokenError("account marked needs_relogin during preflight")
        try:
            backend = OpenAIBackendAPI(active_token)
            try:
                result = backend.get_user_info()
            finally:
                backend.close()
        except InvalidAccessTokenError as exc:
            if fast_fail_on_invalid:
                # 实时选号路径遇 401 直接标记待后台重登并立即失败，让上层秒切其他账号
                self.mark_account_needs_relogin(active_token, event, reason=str(exc))
                raise
            refreshed_token = self.refresh_access_token(active_token, force=True, event=f"{event}:invalid_access_token")
            if refreshed_token and refreshed_token != active_token:
                try:
                    backend = OpenAIBackendAPI(refreshed_token)
                    try:
                        result = backend.get_user_info()
                    finally:
                        backend.close()
                except InvalidAccessTokenError as retry_exc:
                    if self._record_invalid_token_seen(
                        refreshed_token,
                        event,
                        str(retry_exc),
                        defer_invalid_removal=defer_invalid_removal,
                    ):
                        self.remove_invalid_token(refreshed_token, event)
                    raise
                active_token = refreshed_token
            else:
                refreshed_account = self.get_account(active_token)
                # 已交由后台重登队列处理时，不在此处触发 remove_invalid_token 误删账号
                if refreshed_account and refreshed_account.get("needs_relogin"):
                    raise
                if self._record_invalid_token_seen(
                    active_token,
                    event,
                    str(exc),
                    defer_invalid_removal=defer_invalid_removal,
                ):
                    self.remove_invalid_token(active_token, event)
                raise
        if result.pop("is_deactivated", False):
            existing = self.get_account(active_token)
            email = str((result.get("email") or (existing or {}).get("email") or "")).strip()
            self.delete_accounts([active_token], quiet=True)
            log_service.add(
                LOG_TYPE_ACCOUNT,
                "账号已停用-自动移除",
                {
                    "source": event,
                    "token": anonymize_token(active_token),
                    "email": email,
                    "error": "账号已被禁用 (is_deactivated)",
                },
            )
            return None
        # 将刷新成功后的错误清零字段合并进 result，避免先改内存导致无变更判定失真
        result["invalid_count"] = 0
        result["last_invalid_at"] = None
        result["last_refresh_error"] = None
        result["last_refresh_error_at"] = None
        result["needs_relogin"] = False
        result["needs_relogin_at"] = None
        result["relogin_fail_count"] = 0
        result["abnormal_recovery_attempts"] = 0
        result["last_abnormal_recovery_at"] = None
        existing = self.get_account(active_token)
        now = datetime.now(timezone.utc)
        if existing and self._is_text_cooldown_active(existing, now):
            result["text_available"] = False
            result["text_limited_until"] = str(existing.get("text_limited_until") or "")
        else:
            result["text_available"] = True
            result["text_limited_until"] = None
        if existing and self._is_upload_cooldown_active(existing, now):
            until_iso = str(existing.get("upload_limited_until") or "")
            result["upload_quota"] = 0
            result["upload_limited_until"] = until_iso
            result["upload_restore_at"] = until_iso
            if not result.get("restore_at") or until_iso > str(result.get("restore_at")):
                result["restore_at"] = until_iso
            result["limits_progress"] = self._sync_upload_limit_in_progress(
                result.get("limits_progress"),
                0,
                until_iso,
            )
        else:
            result["upload_limited_until"] = None
        if existing and self._is_image_cooldown_active(existing, now):
            until_iso = str(existing.get("image_limited_until") or "")
            result["quota"] = 0
            result["image_limited_until"] = until_iso
            if not result.get("restore_at") or until_iso > str(result.get("restore_at")):
                result["restore_at"] = until_iso
            result["limits_progress"] = self._sync_feature_limit_in_progress(
                result.get("limits_progress"),
                "image_gen",
                0,
                until_iso,
            )
        else:
            result["image_limited_until"] = None
        result["status"] = self._derive_status(result, now)
        return self.update_account(
            active_token,
            result,
            log_only_status_change=True,
            persist=persist,
        )

    # ---- 刷新进度追踪 ----

    def init_refresh_progress(self, progress_id: str, total: int) -> None:
        """初始化刷新进度记录。"""
        with self._refresh_progress_lock:
            self._refresh_progress[progress_id] = {
                "total": total,
                "processed": 0,
                "done": False,
                "error": None,
                "status_counts": {"正常": 0, "限流": 0, "异常": 0, "禁用": 0},
                "total_quota": 0,
                "total_upload_quota": 0,
            }

    def update_refresh_progress(self, progress_id: str, token: str) -> None:
        """刷新单个账号后，更新进度计数。"""
        account = self.get_account(token)
        status = str(account.get("status") or "正常").strip() if account else ""
        quota = max(0, int(account.get("quota") or 0)) if account else 0
        upload_quota = self._effective_upload_quota(account) if account else None

        with self._refresh_progress_lock:
            progress = self._refresh_progress.get(progress_id)
            if progress is None:
                return
            progress["processed"] += 1
            if status:
                progress["status_counts"][status] = progress["status_counts"].get(status, 0) + 1
            progress["total_quota"] += quota
            if status == "正常" and upload_quota is not None:
                progress["total_upload_quota"] = int(progress.get("total_upload_quota") or 0) + upload_quota

    def finish_refresh_progress(self, progress_id: str, result: dict | None = None, error: str | None = None) -> None:
        """标记刷新完成。"""
        with self._refresh_progress_lock:
            progress = self._refresh_progress.get(progress_id)
            if progress is None:
                return
            progress["done"] = True
            progress["result"] = result
            if error:
                progress["error"] = error

    def get_refresh_progress(self, progress_id: str) -> dict | None:
        """查询刷新进度。"""
        with self._refresh_progress_lock:
            progress = self._refresh_progress.get(progress_id)
            return dict(progress) if progress else None

    def clean_refresh_progress(self, progress_id: str) -> None:
        """清理过期进度记录。"""
        with self._refresh_progress_lock:
            self._refresh_progress.pop(progress_id, None)

    # ---- 重新登录进度追踪 ----

    def init_relogin_progress(self, progress_id: str, total: int) -> None:
        """初始化重新登录进度记录。"""
        with self._relogin_progress_lock:
            self._relogin_progress[progress_id] = {
                "total": total,
                "processed": 0,
                "done": False,
                "error": None,
                "results": [],
            }

    def update_relogin_progress(self, progress_id: str, token: str, status: str, error: str | None = None) -> None:
        """更新单个重新登录进度。当所有账号处理完毕时自动标记完成。"""
        with self._relogin_progress_lock:
            progress = self._relogin_progress.get(progress_id)
            if progress is None:
                return
            progress["processed"] += 1
            progress["results"].append({
                "token": anonymize_token(token),
                "status": status,
                "error": error,
            })
            if progress["processed"] >= progress["total"]:
                progress["done"] = True

    def finish_relogin_progress(self, progress_id: str, result: dict | None = None, error: str | None = None) -> None:
        """标记重新登录完成。"""
        with self._relogin_progress_lock:
            progress = self._relogin_progress.get(progress_id)
            if progress is None:
                return
            progress["done"] = True
            progress["result"] = result
            if error:
                progress["error"] = error

    def get_relogin_progress(self, progress_id: str) -> dict | None:
        """查询重新登录进度。"""
        with self._relogin_progress_lock:
            progress = self._relogin_progress.get(progress_id)
            return dict(progress) if progress else None

    def clean_relogin_progress(self, progress_id: str) -> None:
        """清理过期进度记录。"""
        with self._relogin_progress_lock:
            self._relogin_progress.pop(progress_id, None)

    def refresh_accounts(
        self,
        access_tokens: list[str],
        progress_id: str | None = None,
        defer_invalid_removal: bool = True,
        max_workers: int | None = None,
    ) -> dict[str, Any]:
        # 先解析已被同账号导入合并/轮换替换的旧 token 别名，避免同一账号被并发重复刷新
        access_tokens = list(
            dict.fromkeys(
                resolved
                for token in access_tokens
                if token and (resolved := self.resolve_access_token(token) or token)
            )
        )
        if not access_tokens:
            items = self.list_accounts()
            result = {"refreshed": 0, "errors": [], "items": items, "relogined": 0}
            if progress_id:
                self.finish_refresh_progress(progress_id, result)
            return result

        refreshed = 0
        errors = []
        worker_limit = 10 if max_workers is None else max(1, int(max_workers))
        max_workers = min(worker_limit, len(access_tokens))
        # 文件/Git 存储不支持单行增量写，巡检批量刷新结束后统一落盘一次
        defer_persist = not self.storage.supports_incremental_accounts
        completed_any = False

        if progress_id:
            self.init_refresh_progress(progress_id, len(access_tokens))

        executor = ThreadPoolExecutor(max_workers=max_workers)
        try:
            futures = {
                executor.submit(
                    self.fetch_remote_info,
                    token,
                    "refresh_accounts",
                    defer_invalid_removal,
                    persist=not defer_persist,
                ): token
                for token in access_tokens
            }
            for future in as_completed(futures):
                token = futures[future]
                try:
                    account = future.result()
                except (KeyboardInterrupt, SystemExit):
                    executor.shutdown(wait=False, cancel_futures=True)
                    raise
                except Exception as exc:
                    error_str = str(exc)
                    # TLS/代理连接错误是网络问题，不计入账号失败
                    from services.protocol.conversation import is_tls_connection_error
                    if not is_tls_connection_error(error_str):
                        errors.append({"token": anonymize_token(token), "error": error_str})
                else:
                    completed_any = True
                    if account is not None:
                        refreshed += 1

                if progress_id:
                    self.update_refresh_progress(progress_id, token)
        except (KeyboardInterrupt, SystemExit):
            if progress_id:
                self.finish_refresh_progress(progress_id, error="cancelled")
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        else:
            executor.shutdown(wait=True, cancel_futures=True)

        if defer_persist and completed_any:
            self._persist_full()

        # 自动重新登录异常账号（仅当配置开启时，后台受限并发执行避免触发登录风暴）
        relogin_targets: list[str] = []
        if config.auto_relogin_after_refresh:
            for token in access_tokens:
                account = self.get_account(token)
                if not account:
                    continue
                status = str(account.get("status") or "").strip()
                if status != "异常":
                    continue
                if not self._has_oauth_relogin_credentials(account):
                    continue
                relogin_targets.append(token)
            if relogin_targets:
                def _run_auto_relogin(targets: list[str]) -> None:
                    workers = min(self._OAUTH_RELOGIN_MAX_CONCURRENCY, len(targets))
                    with ThreadPoolExecutor(max_workers=workers) as relogin_executor:
                        futures = [
                            relogin_executor.submit(
                                self._relogin_single_account,
                                target_token,
                                "auto_relogin_after_refresh",
                                None,
                                respect_backoff=True,
                            )
                            for target_token in targets
                        ]
                        for future in as_completed(futures):
                            try:
                                future.result()
                            except Exception:
                                pass

                Thread(
                    target=_run_auto_relogin,
                    args=(relogin_targets,),
                    name="auto-oauth-relogin",
                    daemon=True,
                ).start()
        relogined = len(relogin_targets)

        result = {
            "refreshed": refreshed,
            "errors": errors,
            "items": self.list_accounts(),
            "relogined": relogined,
        }

        if progress_id:
            self.finish_refresh_progress(progress_id, result)

        return result

    def re_login_accounts(self, access_tokens: list[str], progress_id: str | None = None) -> dict[str, Any]:
        """对选中账号执行标准 OAuth 重新登录流程（支持密码 + 可选 2FA TOTP）。

        仅对包含 email + password 的账号有效，后台按全局并发上限排队执行。
        登录成功后自动恢复状态并刷新远程配额。
        """
        access_tokens = list(dict.fromkeys(token for token in access_tokens if token))
        if not access_tokens:
            result = {"relogined": 0, "skipped": 0, "errors": [], "items": self.list_accounts()}
            if progress_id:
                self.finish_relogin_progress(progress_id, result)
            return result

        if progress_id:
            self.init_relogin_progress(progress_id, len(access_tokens))

        relogin_targets: list[str] = []
        skipped = 0
        errors = []

        for token in access_tokens:
            account = self.get_account(token)
            if not account:
                errors.append({"token": anonymize_token(token), "error": "账号不存在"})
                if progress_id:
                    self.update_relogin_progress(progress_id, token, "跳过", "账号不存在")
                continue

            if not self._has_oauth_relogin_credentials(account):
                skipped += 1
                if progress_id:
                    self.update_relogin_progress(progress_id, token, "跳过", "无邮箱密码")
                continue

            relogin_targets.append(token)

        relogined = len(relogin_targets)
        result = {
            "relogined": relogined,
            "skipped": skipped,
            "errors": errors,
            "items": self.list_accounts(),
        }

        if relogin_targets:
            def _run_manual_relogin(targets: list[str]) -> None:
                try:
                    workers = min(self._OAUTH_RELOGIN_MAX_CONCURRENCY, len(targets))
                    with ThreadPoolExecutor(max_workers=workers) as relogin_executor:
                        futures = [
                            relogin_executor.submit(
                                self._relogin_single_account,
                                target_token,
                                "manual_relogin",
                                progress_id,
                                respect_backoff=False,
                            )
                            for target_token in targets
                        ]
                        for future in as_completed(futures):
                            try:
                                future.result()
                            except Exception:
                                pass
                    if progress_id:
                        self.finish_relogin_progress(
                            progress_id,
                            {
                                "relogined": relogined,
                                "skipped": skipped,
                                "errors": errors,
                                "items": self.list_accounts(),
                            },
                        )
                except Exception as exc:
                    if progress_id:
                        self.finish_relogin_progress(progress_id, error=str(exc))

            Thread(
                target=_run_manual_relogin,
                args=(relogin_targets,),
                name="manual-oauth-relogin",
                daemon=True,
            ).start()
        elif progress_id:
            self.finish_relogin_progress(progress_id, result)

        return result

    def build_export_items(self, access_tokens: list[str] | None = None) -> list[dict[str, str]]:
        target_tokens = set(token for token in (access_tokens or []) if token)
        with self._lock:
            accounts = [
                dict(item)
                for item in self._accounts.values()
                if not target_tokens or str(item.get("access_token") or "") in target_tokens
            ]

        items: list[dict[str, str]] = []
        for account in accounts:
            access_token = str(account.get("access_token") or "").strip()
            refresh_token = str(account.get("refresh_token") or "").strip()
            id_token = str(account.get("id_token") or "").strip()
            if not access_token or not refresh_token or not id_token:
                continue

            access_payload = self._decode_jwt_payload(access_token)
            id_payload = self._decode_jwt_payload(id_token)
            auth_claim = access_payload.get("https://api.openai.com/auth")
            auth_claim = auth_claim if isinstance(auth_claim, dict) else {}
            profile_claim = access_payload.get("https://api.openai.com/profile")
            profile_claim = profile_claim if isinstance(profile_claim, dict) else {}

            email = (
                str(account.get("email") or "").strip()
                or str(profile_claim.get("email") or "").strip()
                or str(id_payload.get("email") or "").strip()
            )
            account_id = (
                str(account.get("account_id") or "").strip()
                or str(auth_claim.get("chatgpt_account_id") or "").strip()
                or str(account.get("user_id") or "").strip()
            )
            item = {
                "type": str(account.get("export_type") or "codex"),
                "email": email,
                "account_id": account_id,
                "access_token": access_token,
                "refresh_token": refresh_token,
                "id_token": id_token,
                "expired": self._timestamp_to_iso(access_payload.get("exp")),
                "last_refresh": self._timestamp_to_iso(access_payload.get("iat")),
            }
            password = str(account.get("password") or "").strip()
            if password:
                item["password"] = password
            items.append(item)
        return items

    def get_stats(self) -> dict:
        with self._lock:
            items = list(self._accounts.values())
        total = len(items)
        active = sum(1 for a in items if a.get("status") == "正常")
        limited = sum(1 for a in items if a.get("status") == "限流")
        abnormal = sum(1 for a in items if a.get("status") == "异常")
        disabled = sum(1 for a in items if a.get("status") == "禁用")
        total_quota = sum(max(0, int(a.get("quota") or 0)) for a in items if a.get("status") == "正常")
        total_upload_quota = sum(
            q for a in items
            if a.get("status") == "正常" and (q := self._effective_upload_quota(a)) is not None
        )
        total_success = sum(int(a.get("success") or 0) for a in items)
        total_fail = sum(int(a.get("fail") or 0) for a in items)
        by_type = {}
        for a in items:
            t = a.get("type", "unknown")
            by_type[t] = by_type.get(t, 0) + 1
        return {
            "total": total,
            "cumulative_total": self._cumulative_total,
            "active": active,
            "limited": limited,
            "abnormal": abnormal,
            "disabled": disabled,
            "total_quota": total_quota,
            "total_upload_quota": total_upload_quota,
            "total_success": total_success,
            "total_fail": total_fail,
            "by_type": by_type,
        }

    def account_health(self) -> dict:
        stats = self.get_stats()
        return {
            "healthy": stats["active"] > 0,
            "status": "ok" if stats["active"] > 0 else "degraded",
            **stats,
        }


account_service = AccountService(config.get_storage_backend())
