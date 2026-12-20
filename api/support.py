from __future__ import annotations

from pathlib import Path
from threading import Event, Thread

from fastapi import HTTPException, Request

from services.account_service import account_service
from services.auth_service import auth_service
from services.config import config

BASE_DIR = Path(__file__).resolve().parents[1]
WEB_DIST_DIR = BASE_DIR / "web_dist"


def extract_bearer_token(authorization: str | None) -> str:
    scheme, _, value = str(authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return ""
    return value.strip()


def _legacy_admin_identity(token: str) -> dict[str, object] | None:
    auth_key = str(config.auth_key or "").strip()
    if auth_key and token == auth_key:
        return {"id": "admin", "name": "管理员", "role": "admin"}
    return None


def require_identity(authorization: str | None) -> dict[str, object]:
    token = extract_bearer_token(authorization)
    identity = _legacy_admin_identity(token) or auth_service.authenticate(token)
    if identity is None:
        raise HTTPException(status_code=401, detail={"error": "密钥无效或已失效，请重新登录"})
    return identity


def require_auth_key(authorization: str | None) -> None:
    require_identity(authorization)


def require_admin(authorization: str | None) -> dict[str, object]:
    identity = require_identity(authorization)
    if identity.get("role") != "admin":
        raise HTTPException(status_code=403, detail={"error": "需要管理员权限才能执行这个操作"})
    return identity


def resolve_image_base_url(request: Request) -> str:
    return config.base_url or f"{request.url.scheme}://{request.headers.get('host', request.url.netloc)}"


def raise_image_quota_error(exc: Exception) -> None:
    message = str(exc)
    if "no available image quota" in message.lower():
        raise HTTPException(status_code=429, detail={"error": "no available image quota"}) from exc
    raise HTTPException(status_code=502, detail={"error": message}) from exc


def sanitize_cpa_pool(pool: dict | None) -> dict | None:
    if not isinstance(pool, dict):
        return None
    return {key: value for key, value in pool.items() if key != "secret_key"}


def sanitize_cpa_pools(pools: list[dict]) -> list[dict]:
    return [sanitized for pool in pools if (sanitized := sanitize_cpa_pool(pool)) is not None]


def sanitize_sub2api_server(server: dict | None) -> dict | None:
    if not isinstance(server, dict):
        return None
    sanitized = {key: value for key, value in server.items() if key not in {"password", "api_key"}}
    sanitized["has_api_key"] = bool(str(server.get("api_key") or "").strip())
    return sanitized


def sanitize_sub2api_servers(servers: list[dict]) -> list[dict]:
    return [sanitized for server in servers if (sanitized := sanitize_sub2api_server(server)) is not None]


def start_limited_account_watcher(stop_event: Event) -> Thread:
    def worker() -> None:
        while not stop_event.is_set():
            try:
                # 仅巡检已到恢复窗口的限流号与临期/保活 token，不再对全量正常号周期性探活 /backend-api/me
                limited_tokens = account_service.list_limited_tokens(
                    due_only=True,
                    limit=account_service._WATCHER_LIMITED_BATCH_SIZE,
                )
                expiring_tokens = account_service.list_expiring_access_tokens(
                    limit=account_service._WATCHER_EXPIRING_TOKEN_BATCH_SIZE,
                )
                keepalive_tokens = account_service.list_refresh_token_keepalive_tokens()

                limited_token_set = set(limited_tokens)
                expiring_only_tokens = [
                    token for token in expiring_tokens if token not in limited_token_set
                ]
                handled_token_set = limited_token_set | set(expiring_only_tokens)
                keepalive_tokens = [
                    token for token in keepalive_tokens if token not in handled_token_set
                ]

                if limited_tokens:
                    print(
                        "[account-watcher] checking "
                        f"{len(limited_tokens)} due limited accounts "
                        f"(max_workers={account_service._WATCHER_REFRESH_MAX_CONCURRENCY})"
                    )
                    account_service.refresh_accounts(
                        limited_tokens,
                        max_workers=account_service._WATCHER_REFRESH_MAX_CONCURRENCY,
                    )
                    account_service.mark_watcher_limited_probed(limited_tokens)
                if expiring_only_tokens:
                    print(
                        "[account-watcher] refreshing "
                        f"{len(expiring_only_tokens)} expiring access tokens"
                    )
                    result = account_service.refresh_expiring_access_tokens(expiring_only_tokens)
                    if result.get("errors"):
                        print(f"[account-watcher] expiring refresh errors: {result['errors']}")
                if keepalive_tokens:
                    print(f"[account-watcher] keepalive {len(keepalive_tokens)} refresh tokens")
                    result = account_service.keepalive_refresh_tokens(keepalive_tokens)
                    if result.get("errors"):
                        print(f"[account-watcher] keepalive errors: {result['errors']}")
                relogin_summary = account_service.enqueue_expiring_relogin_accounts()
                if any(relogin_summary.values()):
                    print(
                        "[account-watcher] queued expired accounts without refresh_token: "
                        f"expired={relogin_summary['queued_expired']}, "
                        f"removed={relogin_summary['removed_expired']}"
                    )
                upgrade_summary = account_service.upgrade_web_accounts_without_refresh_token()
                if any(upgrade_summary.values()):
                    print(
                        "[account-watcher] lossless web upgrade: "
                        f"upgraded={upgrade_summary['upgraded']}, "
                        f"failed={upgrade_summary['failed']}, "
                        f"removed={upgrade_summary['removed']}, "
                        f"skipped={upgrade_summary['skipped']}"
                    )
                abnormal_summary = account_service.recover_abnormal_accounts()
                if any(abnormal_summary.values()):
                    print(
                        "[account-watcher] abnormal recovery: "
                        f"probe={abnormal_summary['recovered_probe']}, "
                        f"relogin={abnormal_summary['recovered_relogin']}, "
                        f"removed={abnormal_summary['removed']}, "
                        f"failed={abnormal_summary['failed']}"
                    )
            except Exception as exc:
                print(f"[account-watcher] fail {exc}")
            # 每轮动态读取巡检间隔，后台改配置后下一轮自动生效
            interval_seconds = max(1, int(config.refresh_account_interval_minute)) * 60
            stop_event.wait(interval_seconds)

    thread = Thread(target=worker, name="account-watcher", daemon=True)
    thread.start()
    return thread


def start_account_relogin_worker(stop_event: Event) -> Thread:
    """独立后台重登任务：异步消费被 401 标记为 needs_relogin 的账号，与前台请求解耦。"""
    def worker() -> None:
        while not stop_event.is_set():
            try:
                processed = account_service.process_pending_relogin_accounts(stop_event=stop_event)
                if processed > 0:
                    continue
            except Exception as exc:
                print(f"[account-relogin] fail {exc}")
            # 新 401 账号入队时立刻唤醒；无新任务时最多每 30 秒检查一次退避到期账号
            account_service.wait_for_relogin_wakeup(stop_event, timeout=30.0)

    thread = Thread(target=worker, name="account-relogin-worker", daemon=True)
    thread.start()
    return thread


def resolve_web_asset(requested_path: str) -> Path | None:
    if not WEB_DIST_DIR.exists():
        return None
    clean_path = requested_path.strip("/")
    base_dir = WEB_DIST_DIR.resolve()
    candidates = [base_dir / "index.html"] if not clean_path else [
        base_dir / Path(clean_path),
        base_dir / clean_path / "index.html",
        base_dir / f"{clean_path}.html",
    ]
    for candidate in candidates:
        try:
            candidate.resolve().relative_to(base_dir)
        except ValueError:
            continue
        if candidate.is_file():
            return candidate
    return None
