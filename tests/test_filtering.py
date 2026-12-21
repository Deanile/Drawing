"""Tests for typed, source-local advanced filtering."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal

import pandas as pd

from core.filtering import (
    FilterRule,
    filter_dataframe,
    infer_column_profiles,
    is_missing_value,
)
from core.security import apply_pii_mask


def test_profiles_infer_conservatively_from_native_values() -> None:
    rows = [
        {
            "時間_UTC": "2026-03-01T00:00:00+00:00",
            "原始時間_Unix": 1772323200,
            "大小_Bytes": "1024",
            "狀態": "ok",
            "啟用": True,
            "Payload": {"name": "first"},
        },
        {
            "時間_UTC": "2026-03-02T00:00:00+00:00",
            "原始時間_Unix": 1772409600,
            "大小_Bytes": "2048",
            "狀態": "ok",
            "啟用": False,
            "Payload": {"name": "second"},
        },
        {
            "時間_UTC": None,
            "原始時間_Unix": 1772496000,
            "大小_Bytes": "4096",
            "狀態": "error",
            "啟用": True,
            "Payload": {"name": "third"},
        },
        {
            "時間_UTC": "2026-03-04T00:00:00+00:00",
            "原始時間_Unix": 1772582400,
            "大小_Bytes": "8192",
            "狀態": "ok",
            "啟用": False,
            "Payload": {"name": "fourth"},
        },
        {
            "時間_UTC": "2026-03-05T00:00:00+00:00",
            "原始時間_Unix": 1772668800,
            "大小_Bytes": "16384",
            "狀態": "ok",
            "啟用": True,
            "Payload": {"name": "fifth"},
        },
    ]

    profiles = infer_column_profiles(rows, list(rows[0]))

    assert profiles["時間_UTC"].kind == "datetime"
    assert profiles["原始時間_Unix"].kind == "number"
    assert profiles["大小_Bytes"].kind == "text"
    assert profiles["狀態"].kind == "choice"
    assert profiles["狀態"].choices == ("ok", "error")
    assert profiles["啟用"].kind == "boolean"
    assert profiles["Payload"].kind == "structured"


def test_filter_engine_combines_keyword_and_advanced_rules() -> None:
    frame = pd.DataFrame(
        [
            {
                "時間_UTC": "2026-03-01T08:00:00+08:00",
                "使用者": "Alice",
                "連接埠": 22,
                "狀態": "failed",
            },
            {
                "時間_UTC": "2026-03-01T01:00:00+00:00",
                "使用者": "bob",
                "連接埠": 23,
                "狀態": "success",
            },
            {
                "時間_UTC": "2026-03-03T00:00:00+00:00",
                "使用者": "Alice",
                "連接埠": 443,
                "狀態": "success",
            },
        ]
    )
    rules = [
        FilterRule("連接埠", "number", "between", Decimal("20"), Decimal("30")),
        FilterRule("狀態", "choice", "any_of", ["failed"]),
    ]

    matching = filter_dataframe(frame, keyword="alice", rules=rules, match_mode="all")
    any_matching = filter_dataframe(frame, rules=rules, match_mode="any")

    assert matching.index.tolist() == [0]
    assert any_matching.index.tolist() == [0, 1]
    assert len(frame) == 3


def test_utc_range_and_numeric_override_match_normalized_values() -> None:
    frame = pd.DataFrame(
        [
            {"時間_UTC": "2026-03-01T08:00:00+08:00", "大小_Bytes": "1024"},
            {"時間_UTC": "2026-03-01T03:00:00+00:00", "大小_Bytes": "2048"},
            {"時間_UTC": "2026-03-02T00:00:00+00:00", "大小_Bytes": "4096"},
        ]
    )
    rules = [
        FilterRule(
            "時間_UTC",
            "datetime",
            "between",
            datetime(2026, 3, 1, 0, 0, tzinfo=timezone.utc),
            datetime(2026, 3, 1, 12, 0, tzinfo=timezone.utc),
        ),
        FilterRule("大小_Bytes", "number", "greater_than", "1000"),
    ]

    matching = filter_dataframe(frame, rules=rules)

    assert matching.index.tolist() == [0, 1]


def test_missing_blank_and_boolean_values_remain_distinct() -> None:
    frame = pd.DataFrame(
        {
            "文字": [None, "", "   ", "value"],
            "布林": [None, True, 1, False],
            "數值": [float("nan"), 0, 1, 2],
        }
    )

    missing = filter_dataframe(
        frame,
        rules=[FilterRule("文字", "text", "is_missing")],
    )
    blank = filter_dataframe(
        frame,
        rules=[FilterRule("文字", "text", "is_blank")],
    )
    true_only = filter_dataframe(
        frame,
        rules=[FilterRule("布林", "boolean", "is_true")],
    )

    assert missing.index.tolist() == [0]
    assert blank.index.tolist() == [1, 2]
    assert true_only.index.tolist() == [1]
    assert is_missing_value(pd.NA)
    assert is_missing_value(pd.NaT)
    assert not is_missing_value([])
    assert filter_dataframe(
        frame,
        rules=[FilterRule("文字", "text", "is_not_blank")],
    ).index.tolist() == [3]


def test_structured_text_search_and_pii_mask_use_visible_values() -> None:
    rows = apply_pii_mask(
        [
            {
                "命令": "cat /home/alice/private.txt",
                "網址": "https://example.test/?token=secret-value",
                "metadata": {"path": "/home/alice/private.txt"},
            },
            {"命令": "ls /tmp", "網址": "", "metadata": {"path": "/tmp"}},
        ],
        enabled=True,
    )
    frame = pd.DataFrame(rows)

    hidden_username = filter_dataframe(frame, keyword="alice")
    visible_mask = filter_dataframe(frame, keyword="[REDACTED]")
    nested_search = filter_dataframe(
        frame,
        rules=[FilterRule("metadata", "structured", "contains", "private.txt")],
    )

    assert hidden_username.empty
    assert visible_mask.index.tolist() == [0]
    assert nested_search.index.tolist() == [0]
