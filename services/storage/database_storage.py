from __future__ import annotations

import json
from typing import Any

from sqlalchemy import Column, Integer, String, Text, create_engine, inspect, or_, text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from services.storage.account_identity import (
    backfill_identity_fields,
    deduplicate_account_records,
    extract_account_key,
    group_duplicate_account_indices,
    merge_duplicate_accounts,
)
from services.storage.base import StorageBackend

Base = declarative_base()


class AccountModel(Base):
    """账号数据模型"""
    __tablename__ = "accounts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    access_token = Column(String(2048), unique=True, nullable=False, index=True)
    # 账号规范唯一标识（uid/email/sub），数据库层唯一索引兜底防重复导入
    account_key = Column(String(255), unique=True, nullable=True, index=True)
    data = Column(Text, nullable=False)  # JSON 格式存储完整账号数据


class AuthKeyModel(Base):
    """鉴权密钥数据模型"""
    __tablename__ = "auth_keys"

    id = Column(Integer, primary_key=True, autoincrement=True)
    key_id = Column(String(255), unique=True, nullable=False, index=True)
    data = Column(Text, nullable=False)


class DatabaseStorageBackend(StorageBackend):
    """数据库存储后端（支持 SQLite、PostgreSQL、MySQL 等）"""

    supports_incremental_accounts = True

    def __init__(self, database_url: str):
        self.database_url = database_url
        engine_kwargs: dict[str, Any] = {
            "pool_pre_ping": True,  # 自动检测连接是否有效
            "pool_recycle": 3600,   # 1小时回收连接
        }
        if "sqlite" not in database_url.lower():
            # 高并发巡检与请求同时写库时放大连接池，避免 QueuePool 等待超时
            engine_kwargs["pool_size"] = 10
            engine_kwargs["max_overflow"] = 20
        self.engine = create_engine(database_url, **engine_kwargs)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self._ensure_account_uniqueness_schema()

    def _has_unique_account_key_constraint(self) -> bool:
        """检查 accounts 表是否已具备 account_key 列的唯一索引或唯一约束。"""
        insp = inspect(self.engine)
        for idx in insp.get_indexes("accounts"):
            if bool(idx.get("unique")) and list(idx.get("column_names") or []) == ["account_key"]:
                return True
        try:
            for uc in insp.get_unique_constraints("accounts"):
                if list(uc.get("column_names") or []) == ["account_key"]:
                    return True
        except NotImplementedError:
            pass
        return False

    def _ensure_account_uniqueness_schema(self) -> None:
        """自动为存量数据库补齐 account_key 列、清理旧重复账号并创建唯一索引。"""
        insp = inspect(self.engine)
        if "accounts" not in insp.get_table_names():
            return

        columns = {col["name"] for col in insp.get_columns("accounts")}
        if "account_key" not in columns:
            with self.engine.begin() as conn:
                conn.execute(text("ALTER TABLE accounts ADD COLUMN account_key VARCHAR(255)"))

        if not self._has_unique_account_key_constraint():
            # 创建唯一索引前必须先合并历史重复行并回填 account_key
            stats = self.cleanup_duplicate_accounts()
            if stats["removed"] > 0 or stats["backfilled"] > 0:
                print(
                    "[storage] Cleaned duplicate accounts before creating unique index: "
                    f"before={stats['before']}, after={stats['after']}, "
                    f"removed={stats['removed']}, backfilled={stats['backfilled']}",
                    flush=True,
                )
            with self.engine.begin() as conn:
                conn.execute(
                    text("CREATE UNIQUE INDEX ix_accounts_account_key ON accounts (account_key)")
                )

    def cleanup_duplicate_accounts(self) -> dict[str, int]:
        """在单事务内合并数据库中的历史重复账号并回填 account_key。"""
        session = self.Session()
        try:
            rows = session.query(AccountModel).order_by(AccountModel.id.asc()).all()
            valid_rows: list[AccountModel] = []
            valid_dicts: list[dict[str, Any]] = []
            for row in rows:
                try:
                    data = json.loads(row.data)
                except json.JSONDecodeError:
                    continue
                if isinstance(data, dict):
                    valid_rows.append(row)
                    valid_dicts.append(data)

            if not valid_rows:
                return {"before": 0, "after": 0, "removed": 0, "backfilled": 0}

            groups = group_duplicate_account_indices(valid_dicts)
            rows_to_delete: list[AccountModel] = []
            pending_updates: list[tuple[AccountModel, str, str | None, str]] = []
            removed = 0
            backfilled = 0

            for group in groups:
                if len(group) == 1:
                    row = valid_rows[group[0]]
                    item = backfill_identity_fields(valid_dicts[group[0]])
                    token = str(item.get("access_token") or row.access_token or "").strip()
                    key = extract_account_key(item)
                    new_json = json.dumps(item, ensure_ascii=False)
                    if row.access_token != token or row.account_key != key or row.data != new_json:
                        pending_updates.append((row, token, key, new_json))
                        backfilled += 1
                    continue

                merged = merge_duplicate_accounts([valid_dicts[i] for i in group])
                new_token = str(merged.get("access_token") or "").strip()
                new_key = extract_account_key(merged)
                new_json = json.dumps(merged, ensure_ascii=False)

                group_rows = [valid_rows[i] for i in group]
                keep_row = next((r for r in group_rows if r.access_token == new_token), group_rows[0])
                for other in group_rows:
                    if other.id != keep_row.id:
                        rows_to_delete.append(other)
                        removed += 1
                pending_updates.append((keep_row, new_token or keep_row.access_token, new_key, new_json))

            # 先删除重复行并 flush，避免更新保留行的 access_token/account_key 时触发瞬时唯一约束冲突
            if rows_to_delete:
                for row in rows_to_delete:
                    session.delete(row)
                session.flush()

            for keep_row, new_token, new_key, new_json in pending_updates:
                keep_row.access_token = new_token
                keep_row.account_key = new_key
                keep_row.data = new_json

            if rows_to_delete or pending_updates:
                session.commit()

            return {
                "before": len(valid_rows),
                "after": len(groups),
                "removed": removed,
                "backfilled": backfilled,
            }
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def load_accounts(self) -> list[dict[str, Any]]:
        """从数据库加载账号数据"""
        session = self.Session()
        try:
            accounts = []
            for row in session.query(AccountModel).all():
                try:
                    account_data = json.loads(row.data)
                    if isinstance(account_data, dict):
                        accounts.append(account_data)
                except json.JSONDecodeError:
                    continue
            return accounts
        finally:
            session.close()

    def save_accounts(self, accounts: list[dict[str, Any]]) -> None:
        """保存账号数据到数据库（按 access_token 与 account_key 去重并原子差异同步）。"""
        self._save_account_rows(accounts)

    def upsert_accounts(
        self,
        accounts: list[dict[str, Any]],
        all_accounts: list[dict[str, Any]],
    ) -> None:
        """按 access_token 与 account_key 批量增量 upsert，同账号自动覆盖更新而非插入重复行。"""
        deduped_items, _ = deduplicate_account_records(accounts)
        entries: list[tuple[str, str | None, str]] = []
        tokens: list[str] = []
        account_keys: list[str] = []
        for item in deduped_items:
            normalized = backfill_identity_fields(item)
            token = str(normalized.get("access_token") or "").strip()
            if not token:
                continue
            key = extract_account_key(normalized)
            data_json = json.dumps(normalized, ensure_ascii=False)
            entries.append((token, key, data_json))
            tokens.append(token)
            if key:
                account_keys.append(key)
        if not entries:
            return

        session = self.Session()
        try:
            conditions = [AccountModel.access_token.in_(tokens)]
            if account_keys:
                conditions.append(AccountModel.account_key.in_(account_keys))
            existing_rows = (
                session.query(AccountModel)
                .filter(or_(*conditions))
                .all()
            )
            by_token: dict[str, AccountModel] = {row.access_token: row for row in existing_rows}
            by_key: dict[str, AccountModel] = {
                row.account_key: row for row in existing_rows if row.account_key
            }

            plan: list[tuple[AccountModel | None, str, str | None, str]] = []
            rows_to_delete: dict[int, AccountModel] = {}
            claimed_ids: set[int] = set()

            for token, key, data_json in entries:
                matched: list[AccountModel] = []
                row_by_token = by_token.get(token)
                if row_by_token is not None and row_by_token.id not in claimed_ids:
                    matched.append(row_by_token)
                row_by_key = by_key.get(key) if key else None
                if (
                    row_by_key is not None
                    and row_by_key.id not in claimed_ids
                    and all(r.id != row_by_key.id for r in matched)
                ):
                    matched.append(row_by_key)

                if matched:
                    keep = matched[0]
                    claimed_ids.add(keep.id)
                    for extra in matched[1:]:
                        claimed_ids.add(extra.id)
                        rows_to_delete[extra.id] = extra
                    plan.append((keep, token, key, data_json))
                else:
                    plan.append((None, token, key, data_json))

            if rows_to_delete:
                for extra_row in rows_to_delete.values():
                    session.delete(extra_row)
                session.flush()

            for keep, token, key, data_json in plan:
                if keep is not None:
                    if keep.access_token != token:
                        keep.access_token = token
                    if keep.account_key != key:
                        keep.account_key = key
                    if keep.data != data_json:
                        keep.data = data_json
                else:
                    session.add(AccountModel(access_token=token, account_key=key, data=data_json))
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def delete_accounts_by_tokens(
        self,
        tokens: list[str],
        all_accounts: list[dict[str, Any]],
    ) -> None:
        """按 access_token 精确删除对应行，不触碰其他账号记录。"""
        target_tokens = list(dict.fromkeys(str(token or "").strip() for token in tokens if str(token or "").strip()))
        if not target_tokens:
            return

        session = self.Session()
        try:
            (
                session.query(AccountModel)
                .filter(AccountModel.access_token.in_(target_tokens))
                .delete(synchronize_session=False)
            )
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def replace_account_token(
        self,
        old_token: str,
        account: dict[str, Any],
        all_accounts: list[dict[str, Any]],
    ) -> None:
        """在单事务内完成 access_token 轮换或同账号覆盖更新，防止出现新旧重复行。"""
        normalized = backfill_identity_fields(account)
        new_token = str(normalized.get("access_token") or "").strip()
        if not new_token:
            return
        old_key_token = str(old_token or "").strip()
        new_account_key = extract_account_key(normalized)
        data_json = json.dumps(normalized, ensure_ascii=False)

        session = self.Session()
        try:
            lookup_tokens = (
                [new_token]
                if not old_key_token or old_key_token == new_token
                else [old_key_token, new_token]
            )
            conditions = [AccountModel.access_token.in_(lookup_tokens)]
            if new_account_key:
                conditions.append(AccountModel.account_key == new_account_key)
            rows = (
                session.query(AccountModel)
                .filter(or_(*conditions))
                .all()
            )
            keep_row = (
                next((r for r in rows if r.access_token == new_token), None)
                or next((r for r in rows if old_key_token and r.access_token == old_key_token), None)
                or (rows[0] if rows else None)
            )
            extras = [r for r in rows if keep_row is not None and r.id != keep_row.id]
            if extras:
                for extra in extras:
                    session.delete(extra)
                session.flush()

            if keep_row is not None:
                if keep_row.access_token != new_token:
                    keep_row.access_token = new_token
                if keep_row.account_key != new_account_key:
                    keep_row.account_key = new_account_key
                if keep_row.data != data_json:
                    keep_row.data = data_json
            else:
                session.add(
                    AccountModel(
                        access_token=new_token,
                        account_key=new_account_key,
                        data=data_json,
                    )
                )
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def _save_account_rows(self, accounts: list[dict[str, Any]]) -> None:
        """全量同步 accounts 表时按 access_token 与 account_key 去重并先删后改，避免唯一索引冲突。"""
        deduped_items, _ = deduplicate_account_records(accounts)
        entries: list[tuple[str, str | None, str]] = []
        for item in deduped_items:
            normalized = backfill_identity_fields(item)
            token = str(normalized.get("access_token") or "").strip()
            if not token:
                continue
            entries.append((token, extract_account_key(normalized), json.dumps(normalized, ensure_ascii=False)))

        session = self.Session()
        try:
            existing_rows = session.query(AccountModel).all()
            by_token: dict[str, AccountModel] = {row.access_token: row for row in existing_rows}
            by_key: dict[str, AccountModel] = {
                row.account_key: row for row in existing_rows if row.account_key
            }

            claimed_ids: set[int] = set()
            plan: list[tuple[AccountModel | None, str, str | None, str]] = []
            for token, key, data_json in entries:
                keep = by_token.get(token)
                if keep is not None and keep.id in claimed_ids:
                    keep = None
                if keep is None and key:
                    candidate = by_key.get(key)
                    if candidate is not None and candidate.id not in claimed_ids:
                        keep = candidate
                if keep is not None:
                    claimed_ids.add(keep.id)
                plan.append((keep, token, key, data_json))

            deleted_any = False
            for row in existing_rows:
                if row.id not in claimed_ids:
                    session.delete(row)
                    deleted_any = True
            if deleted_any:
                session.flush()

            for keep, token, key, data_json in plan:
                if keep is not None:
                    if keep.access_token != token:
                        keep.access_token = token
                    if keep.account_key != key:
                        keep.account_key = key
                    if keep.data != data_json:
                        keep.data = data_json
                else:
                    session.add(AccountModel(access_token=token, account_key=key, data=data_json))
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def load_auth_keys(self) -> list[dict[str, Any]]:
        """从数据库加载鉴权密钥数据"""
        return self._load_rows(AuthKeyModel)

    def save_auth_keys(self, auth_keys: list[dict[str, Any]]) -> None:
        """保存鉴权密钥数据到数据库"""
        self._save_rows(AuthKeyModel, auth_keys, "id", "key_id")

    def _load_rows(self, model: type[AccountModel] | type[AuthKeyModel]) -> list[dict[str, Any]]:
        session = self.Session()
        try:
            items = []
            for row in session.query(model).all():
                try:
                    item_data = json.loads(row.data)
                    if isinstance(item_data, dict):
                        items.append(item_data)
                except json.JSONDecodeError:
                    continue
            return items
        finally:
            session.close()

    def _save_rows(
        self,
        model: type[AccountModel] | type[AuthKeyModel],
        items: list[dict[str, Any]],
        source_key: str,
        target_key: str | None = None,
    ) -> None:
        """按唯一键差异同步整表，避免全表 DELETE + INSERT 带来的锁竞争与写放大。"""
        col_name = target_key or source_key
        incoming: dict[str, str] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            key_value = str(item.get(source_key) or "").strip()
            if not key_value:
                continue
            incoming[key_value] = json.dumps(item, ensure_ascii=False)

        session = self.Session()
        try:
            existing_rows = session.query(model).all()
            existing_map = {getattr(row, col_name): row for row in existing_rows}
            for key_value, row in existing_map.items():
                if key_value not in incoming:
                    session.delete(row)
            for key_value, data_json in incoming.items():
                row = existing_map.get(key_value)
                if row is not None:
                    if row.data != data_json:
                        row.data = data_json
                else:
                    session.add(model(**{col_name: key_value}, data=data_json))
            session.commit()
        except Exception as e:
            session.rollback()
            raise e
        finally:
            session.close()

    def health_check(self) -> dict[str, Any]:
        """健康检查"""
        try:
            session = self.Session()
            try:
                # 尝试执行简单查询
                session.execute(text("SELECT 1"))
                count = session.query(AccountModel).count()
                auth_key_count = session.query(AuthKeyModel).count()
                return {
                    "status": "healthy",
                    "backend": "database",
                    "database_url": self._mask_password(self.database_url),
                    "account_count": count,
                    "auth_key_count": auth_key_count,
                }
            finally:
                session.close()
        except Exception as e:
            return {
                "status": "unhealthy",
                "backend": "database",
                "error": str(e),
            }

    def get_backend_info(self) -> dict[str, Any]:
        """获取存储后端信息"""
        db_type = "unknown"
        if "sqlite" in self.database_url:
            db_type = "sqlite"
        elif "postgresql" in self.database_url or "postgres" in self.database_url:
            db_type = "postgresql"
        elif "mysql" in self.database_url:
            db_type = "mysql"
        
        return {
            "type": "database",
            "db_type": db_type,
            "description": f"数据库存储 ({db_type})",
            "database_url": self._mask_password(self.database_url),
        }

    @staticmethod
    def _mask_password(url: str) -> str:
        """隐藏数据库连接字符串中的密码"""
        if "://" not in url:
            return url
        try:
            protocol, rest = url.split("://", 1)
            if "@" in rest:
                credentials, host = rest.split("@", 1)
                if ":" in credentials:
                    username, _ = credentials.split(":", 1)
                    return f"{protocol}://{username}:****@{host}"
            return url
        except Exception:
            return url
