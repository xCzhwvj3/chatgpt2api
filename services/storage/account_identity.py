from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any

# 重复记录合并时优先保留更健康的账号状态
_STATUS_RANK: dict[str, int] = {
    "正常": 3,
    "限流": 2,
    "异常": 1,
    "禁用": 0,
}

# 旧数据去重时，若主记录缺失以下字段，从被合并的旧记录按新鲜度依次补全
_BACKFILL_STRING_FIELDS: tuple[str, ...] = (
    "email",
    "user_id",
    "account_id",
    "refresh_token",
    "id_token",
    "password",
    "totp_secret",
    "proxy",
    "export_type",
    "source_type",
    "default_model_slug",
)

# 重新导入新凭证时应清空的瞬时失败/待重登状态
_TRANSIENT_RESET_FIELDS: dict[str, Any] = {
    "invalid_count": 0,
    "last_invalid_at": None,
    "last_refresh_error": None,
    "last_refresh_error_at": None,
    "last_token_refresh_error": None,
    "last_token_refresh_error_at": None,
    "last_oauth_relogin_error": None,
    "last_oauth_relogin_error_at": None,
    "needs_relogin": False,
    "needs_relogin_at": None,
    "relogin_fail_count": 0,
    "oauth_upgrade_fail_count": 0,
    "oauth_upgrade_next_retry_at": None,
    "abnormal_recovery_attempts": 0,
    "last_abnormal_recovery_at": None,
}


def decode_jwt_payload(token: object) -> dict[str, Any]:
    """解析 JWT 的 payload 段；非 JWT 或格式损坏时返回空 dict。"""
    raw = str(token or "").strip()
    if raw.count(".") < 2:
        return {}
    try:
        payload = raw.split(".")[1]
        payload += "=" * ((4 - len(payload) % 4) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
        return decoded if isinstance(decoded, dict) else {}
    except Exception:
        return {}


def _parse_utc_timestamp(value: object) -> float:
    """将 ISO 或常见时间字符串解析为 UTC 时间戳，失败返回 0.0。"""
    raw = str(value or "").strip()
    if not raw:
        return 0.0
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except Exception:
        try:
            parsed = datetime.strptime(raw, "%Y-%m-%d %H:%M:%S")
        except Exception:
            return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).timestamp()


def extract_account_identity(account: dict[str, Any]) -> dict[str, str]:
    """从账号字段及 access_token/id_token JWT 中提取标准化唯一身份信息。"""
    if not isinstance(account, dict):
        return {"user_id": "", "email": "", "sub": ""}

    access_token = str(account.get("access_token") or account.get("accessToken") or "").strip()
    id_token = str(account.get("id_token") or "").strip()
    access_jwt = decode_jwt_payload(access_token) if access_token else {}
    id_jwt = decode_jwt_payload(id_token) if id_token else {}

    access_auth = access_jwt.get("https://api.openai.com/auth")
    access_auth = access_auth if isinstance(access_auth, dict) else {}
    access_profile = access_jwt.get("https://api.openai.com/profile")
    access_profile = access_profile if isinstance(access_profile, dict) else {}
    id_auth = id_jwt.get("https://api.openai.com/auth")
    id_auth = id_auth if isinstance(id_auth, dict) else {}

    user_id = (
        str(account.get("user_id") or "").strip()
        or str(access_auth.get("user_id") or "").strip()
        or str(access_auth.get("chatgpt_user_id") or "").strip()
        or str(id_auth.get("user_id") or "").strip()
        or str(id_auth.get("chatgpt_user_id") or "").strip()
    )
    email = (
        str(account.get("email") or "").strip().lower()
        or str(access_profile.get("email") or "").strip().lower()
        or str(id_jwt.get("email") or "").strip().lower()
    )
    sub = (
        str(access_jwt.get("sub") or "").strip()
        or str(id_jwt.get("sub") or "").strip()
    )
    return {"user_id": user_id, "email": email, "sub": sub}


def extract_account_identity_tokens(account: dict[str, Any]) -> set[str]:
    """返回账号可用于判重的全部带前缀身份标识集合（uid/email/sub）。"""
    identity = extract_account_identity(account)
    tokens: set[str] = set()
    if identity["user_id"]:
        tokens.add(f"uid:{identity['user_id']}")
    if identity["email"]:
        tokens.add(f"email:{identity['email']}")
    if identity["sub"]:
        tokens.add(f"sub:{identity['sub']}")
    return tokens


def extract_account_key(account: dict[str, Any]) -> str | None:
    """生成写入数据库唯一约束列的规范账号标识；无法识别身份时返回 None。"""
    identity = extract_account_identity(account)
    if identity["user_id"]:
        key = f"uid:{identity['user_id']}"
    elif identity["email"]:
        key = f"email:{identity['email']}"
    elif identity["sub"]:
        key = f"sub:{identity['sub']}"
    else:
        return None
    return key[:255]


def backfill_identity_fields(account: dict[str, Any]) -> dict[str, Any]:
    """当账号缺失 email 或 user_id 时，从 JWT 声明中补齐并返回副本。"""
    result = dict(account)
    identity = extract_account_identity(result)
    if not str(result.get("email") or "").strip() and identity["email"]:
        result["email"] = identity["email"]
    if not str(result.get("user_id") or "").strip() and identity["user_id"]:
        result["user_id"] = identity["user_id"]
    return result


def account_freshness_rank(account: dict[str, Any]) -> tuple[Any, ...]:
    """计算账号记录的新鲜度与健康度排序键，用于在重复记录中选出主记录。"""
    status = str(account.get("status") or "正常").strip()
    status_rank = _STATUS_RANK.get(status, 1)
    not_needs_relogin = 0 if account.get("needs_relogin") else 1
    access_token = str(account.get("access_token") or account.get("accessToken") or "").strip()
    access_jwt = decode_jwt_payload(access_token) if access_token else {}
    try:
        jwt_exp = int(access_jwt.get("exp") or 0)
    except (TypeError, ValueError):
        jwt_exp = 0
    try:
        jwt_iat = int(access_jwt.get("iat") or 0)
    except (TypeError, ValueError):
        jwt_iat = 0
    last_refresh_ts = _parse_utc_timestamp(account.get("last_token_refresh_at"))
    has_rt = 1 if str(account.get("refresh_token") or "").strip() else 0
    has_pw = 1 if str(account.get("password") or "").strip() else 0
    has_totp = 1 if str(account.get("totp_secret") or "").strip() else 0
    created_ts = _parse_utc_timestamp(account.get("created_at"))
    return (
        status_rank,
        not_needs_relogin,
        jwt_exp,
        jwt_iat,
        last_refresh_ts,
        has_rt,
        has_pw,
        has_totp,
        created_ts,
    )


def merge_duplicate_accounts(records: list[dict[str, Any]]) -> dict[str, Any]:
    """将同一账号的多条重复记录合并为一条，保留最新凭证并补全历史凭据与统计。"""
    if not records:
        return {}
    if len(records) == 1:
        return backfill_identity_fields(records[0])

    ranked = sorted(records, key=account_freshness_rank, reverse=True)
    merged = dict(ranked[0])

    for other in ranked[1:]:
        for field in _BACKFILL_STRING_FIELDS:
            if not str(merged.get(field) or "").strip():
                candidate = str(other.get(field) or "").strip()
                if candidate:
                    merged[field] = candidate

    # 保留最早创建时间与最近使用时间
    earliest_created: tuple[float, str] | None = None
    latest_used: tuple[float, str] | None = None
    total_success = 0
    total_fail = 0
    now_ts = datetime.now(timezone.utc).timestamp()

    for record in ranked:
        created_raw = str(record.get("created_at") or "").strip()
        created_ts = _parse_utc_timestamp(created_raw)
        if created_raw and created_ts > 0:
            if earliest_created is None or created_ts < earliest_created[0]:
                earliest_created = (created_ts, created_raw)

        used_raw = str(record.get("last_used_at") or "").strip()
        used_ts = _parse_utc_timestamp(used_raw)
        if used_raw and used_ts > 0:
            if latest_used is None or used_ts > latest_used[0]:
                latest_used = (used_ts, used_raw)

        try:
            total_success += max(0, int(record.get("success") or 0))
        except (TypeError, ValueError):
            pass
        try:
            total_fail += max(0, int(record.get("fail") or 0))
        except (TypeError, ValueError):
            pass

        # 若任意重复记录仍处于有效冷却期，保留最晚的未过期冷却窗口
        for cooldown_field in ("text_limited_until", "upload_limited_until", "image_limited_until"):
            other_raw = str(record.get(cooldown_field) or "").strip()
            other_ts = _parse_utc_timestamp(other_raw)
            if other_ts <= now_ts:
                continue
            cur_ts = _parse_utc_timestamp(merged.get(cooldown_field))
            if other_ts > cur_ts:
                merged[cooldown_field] = other_raw
                if cooldown_field == "text_limited_until":
                    merged["text_available"] = False

    if earliest_created is not None:
        merged["created_at"] = earliest_created[1]
    if latest_used is not None:
        merged["last_used_at"] = latest_used[1]
    merged["success"] = total_success
    merged["fail"] = total_fail

    return backfill_identity_fields(merged)


def group_duplicate_account_indices(records: list[dict[str, Any]]) -> list[list[int]]:
    """按 access_token 与账号身份（uid/email/sub）对记录列表聚类，返回保持首现顺序的索引分组。"""
    n = len(records)
    if n == 0:
        return []

    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            # 保持较早索引为根，输出顺序更稳定
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    seen_by_key: dict[str, int] = {}
    for idx, record in enumerate(records):
        if not isinstance(record, dict):
            continue
        keys: set[str] = set()
        token = str(record.get("access_token") or record.get("accessToken") or "").strip()
        if token:
            keys.add(f"tok:{token}")
        keys.update(extract_account_identity_tokens(record))
        for key in keys:
            prev = seen_by_key.get(key)
            if prev is not None:
                union(prev, idx)
            else:
                seen_by_key[key] = idx

    groups: dict[int, list[int]] = {}
    for idx in range(n):
        root = find(idx)
        groups.setdefault(root, []).append(idx)
    return list(groups.values())


def deduplicate_account_records(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """对账号记录列表按唯一身份去重合并，返回 (去重后列表, 被合并移除的重复条数)。"""
    valid_records = [item for item in records if isinstance(item, dict)]
    if not valid_records:
        return [], 0

    groups = group_duplicate_account_indices(valid_records)
    deduped = [merge_duplicate_accounts([valid_records[i] for i in group]) for group in groups]
    removed = len(valid_records) - len(deduped)
    return deduped, removed


def merge_imported_account(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """将重复导入的新数据合并到已有账号记录上，保留已有密码/2FA/代理与历史统计。"""
    merged = dict(existing)
    old_token = str(existing.get("access_token") or existing.get("accessToken") or "").strip()
    new_token = str(incoming.get("access_token") or incoming.get("accessToken") or "").strip()
    old_rt = str(existing.get("refresh_token") or "").strip()
    new_rt = str(incoming.get("refresh_token") or "").strip()

    for key, value in incoming.items():
        if key == "accessToken":
            continue
        if key == "created_at":
            if not str(merged.get("created_at") or "").strip() and str(value or "").strip():
                merged["created_at"] = value
            continue
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        merged[key] = value

    merged.pop("accessToken", None)
    if new_token:
        merged["access_token"] = new_token
    elif old_token:
        merged["access_token"] = old_token

    token_updated = bool(new_token and new_token != old_token)
    rt_updated = bool(new_rt and new_rt != old_rt)
    if token_updated or rt_updated:
        merged.update(_TRANSIENT_RESET_FIELDS)
        # 重新导入了新凭证时，若原状态是异常且入参未显式指定状态，恢复为正常供后续刷新探测
        if str(existing.get("status") or "").strip() == "异常" and not str(incoming.get("status") or "").strip():
            merged["status"] = "正常"

    return backfill_identity_fields(merged)
