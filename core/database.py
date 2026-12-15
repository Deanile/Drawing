"""In-memory unified forensic database with strictly parameterized query interfaces."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any

from core.models import EvidenceMetadata, UnifiedEvent


class ForensicDatabase:
    """Thread-safe in-memory SQLite store for normalized forensic events and evidence metadata."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS evidence (
                    sha256 TEXT PRIMARY KEY,
                    file_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_size_bytes INTEGER NOT NULL,
                    md5 TEXT NOT NULL,
                    detected_os TEXT NOT NULL,
                    artifact_type TEXT NOT NULL,
                    ingested_at_utc TEXT NOT NULL,
                    event_count INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    os_type TEXT NOT NULL,
                    artifact_source TEXT NOT NULL,
                    event_category TEXT NOT NULL,
                    actor_or_app TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    evidence_sha256 TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp_utc);
                CREATE INDEX IF NOT EXISTS idx_events_os_type ON events(os_type);
                CREATE INDEX IF NOT EXISTS idx_events_category ON events(event_category);
                CREATE INDEX IF NOT EXISTS idx_events_actor ON events(actor_or_app);
                """
            )
            self._conn.commit()

    def add_evidence(
        self, metadata: EvidenceMetadata, events: list[UnifiedEvent]
    ) -> int:
        """Insert or replace an evidence record and its normalized events using parameterized SQL."""
        with self._lock:
            self._conn.execute(
                "DELETE FROM events WHERE evidence_sha256 = ?",
                (metadata.sha256,),
            )
            self._conn.execute(
                """
                INSERT OR REPLACE INTO evidence (
                    sha256, file_name, file_path, file_size_bytes, md5,
                    detected_os, artifact_type, ingested_at_utc, event_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    metadata.sha256,
                    metadata.file_name,
                    metadata.file_path,
                    metadata.file_size_bytes,
                    metadata.md5,
                    metadata.detected_os,
                    metadata.artifact_type,
                    metadata.ingested_at_utc.astimezone(timezone.utc).isoformat(),
                    len(events),
                ),
            )

            rows = [
                (
                    ev.event_id,
                    ev.timestamp_utc.astimezone(timezone.utc).isoformat(),
                    ev.os_type,
                    ev.artifact_source,
                    ev.event_category,
                    ev.actor_or_app,
                    ev.action,
                    json.dumps(ev.details, ensure_ascii=False),
                    metadata.sha256,
                )
                for ev in events
            ]
            self._conn.executemany(
                """
                INSERT OR REPLACE INTO events (
                    event_id, timestamp_utc, os_type, artifact_source,
                    event_category, actor_or_app, action, details_json, evidence_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()
            return len(rows)

    def list_evidence(self) -> list[EvidenceMetadata]:
        """Return all ingested evidence metadata records ordered by ingestion time."""
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT file_name, file_path, file_size_bytes, sha256, md5,
                       detected_os, artifact_type, ingested_at_utc, event_count
                FROM evidence
                ORDER BY ingested_at_utc ASC
                """
            )
            results: list[EvidenceMetadata] = []
            for row in cursor.fetchall():
                results.append(
                    EvidenceMetadata(
                        file_name=row["file_name"],
                        file_path=row["file_path"],
                        file_size_bytes=row["file_size_bytes"],
                        sha256=row["sha256"],
                        md5=row["md5"],
                        detected_os=row["detected_os"],
                        artifact_type=row["artifact_type"],
                        ingested_at_utc=datetime.fromisoformat(row["ingested_at_utc"]),
                        event_count=row["event_count"],
                    )
                )
            return results

    def get_activity_summary(self) -> dict[str, Any]:
        """Compute aggregate statistics, time bounds, and Top 10 actors/applications."""
        with self._lock:
            total_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt, MIN(timestamp_utc) AS min_ts, MAX(timestamp_utc) AS max_ts FROM events"
            ).fetchone()

            os_rows = self._conn.execute(
                "SELECT os_type, COUNT(*) AS cnt FROM events GROUP BY os_type ORDER BY cnt DESC"
            ).fetchall()

            cat_rows = self._conn.execute(
                "SELECT event_category, COUNT(*) AS cnt FROM events GROUP BY event_category ORDER BY cnt DESC"
            ).fetchall()

            top_actors = self._conn.execute(
                """
                SELECT actor_or_app, os_type, COUNT(*) AS event_count
                FROM events
                GROUP BY actor_or_app, os_type
                ORDER BY event_count DESC, actor_or_app ASC
                LIMIT 10
                """
            ).fetchall()

            return {
                "total_events": int(total_row["cnt"]) if total_row else 0,
                "evidence_count": len(self.list_evidence()),
                "time_range_utc": {
                    "earliest": total_row["min_ts"] if total_row else None,
                    "latest": total_row["max_ts"] if total_row else None,
                },
                "events_by_os": {row["os_type"]: int(row["cnt"]) for row in os_rows},
                "events_by_category": {
                    row["event_category"]: int(row["cnt"]) for row in cat_rows
                },
                "top_10_actors_or_apps": [
                    {
                        "actor_or_app": row["actor_or_app"],
                        "os_type": row["os_type"],
                        "count": int(row["event_count"]),
                    }
                    for row in top_actors
                ],
            }

    @staticmethod
    def _normalize_iso_bound(bound: datetime | str | None) -> str | None:
        if bound is None:
            return None
        if isinstance(bound, datetime):
            dt = (
                bound.replace(tzinfo=timezone.utc)
                if bound.tzinfo is None
                else bound.astimezone(timezone.utc)
            )
            return dt.isoformat()
        raw = bound.strip()
        if not raw:
            return None
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat()

    def query_events(
        self,
        start_utc: datetime | str | None = None,
        end_utc: datetime | str | None = None,
        category: str | None = None,
        os_type: str | None = None,
        keyword: str | None = None,
        limit: int = 100,
    ) -> list[UnifiedEvent]:
        """Run a parameterized timeline query against stored normalized events."""
        safe_limit = max(1, min(int(limit), 5000))
        clauses: list[str] = []
        params: list[Any] = []

        start_iso = self._normalize_iso_bound(start_utc)
        if start_iso is not None:
            clauses.append("timestamp_utc >= ?")
            params.append(start_iso)

        end_iso = self._normalize_iso_bound(end_utc)
        if end_iso is not None:
            clauses.append("timestamp_utc <= ?")
            params.append(end_iso)

        if category:
            clauses.append("event_category = ?")
            params.append(category.strip())

        if os_type:
            clauses.append("os_type = ?")
            params.append(os_type.strip().lower())

        if keyword:
            like_pattern = f"%{keyword.strip()}%"
            clauses.append(
                "(actor_or_app LIKE ? OR action LIKE ? OR details_json LIKE ? OR artifact_source LIKE ?)"
            )
            params.extend([like_pattern, like_pattern, like_pattern, like_pattern])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT event_id, timestamp_utc, os_type, artifact_source,
                   event_category, actor_or_app, action, details_json
            FROM events
            {where_sql}
            ORDER BY timestamp_utc ASC
            LIMIT ?
        """
        params.append(safe_limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [
                UnifiedEvent(
                    event_id=row["event_id"],
                    timestamp_utc=datetime.fromisoformat(row["timestamp_utc"]),
                    os_type=row["os_type"],
                    artifact_source=row["artifact_source"],
                    event_category=row["event_category"],
                    actor_or_app=row["actor_or_app"],
                    action=row["action"],
                    details=json.loads(row["details_json"]),
                )
                for row in rows
            ]

    def clear(self) -> None:
        """Clear all loaded evidence and events from the in-memory store."""
        with self._lock:
            self._conn.execute("DELETE FROM events")
            self._conn.execute("DELETE FROM evidence")
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying in-memory SQLite connection."""
        with self._lock:
            self._conn.close()
