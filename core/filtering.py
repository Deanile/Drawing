"""Typed, source-local filtering helpers for native artifact result rows."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from numbers import Real
from typing import Any, Literal, Sequence

import numpy as np
import pandas as pd

FilterKind = Literal["text", "datetime", "number", "boolean", "choice", "structured"]

FILTER_KIND_LABELS: dict[str, str] = {
    "auto": "自動判斷",
    "text": "文字",
    "number": "數值",
    "datetime": "日期時間（UTC）",
    "boolean": "布林值",
    "choice": "選項",
    "structured": "結構化內容",
}

FILTER_OPERATORS: dict[str, tuple[tuple[str, str], ...]] = {
    "text": (
        ("contains", "包含"),
        ("equals", "等於"),
        ("starts_with", "開頭為"),
        ("is_blank", "是空白"),
        ("is_not_blank", "不是空白"),
        ("is_missing", "是空值"),
        ("is_not_missing", "不是空值"),
    ),
    "structured": (
        ("contains", "內容包含"),
        ("equals", "內容等於"),
        ("is_missing", "是空值"),
        ("is_not_missing", "不是空值"),
    ),
    "datetime": (
        ("before", "早於"),
        ("after", "晚於"),
        ("between", "介於"),
        ("is_missing", "是空值"),
        ("is_not_missing", "不是空值"),
    ),
    "number": (
        ("equals", "等於"),
        ("greater_than", "大於"),
        ("greater_equal", "大於等於"),
        ("less_than", "小於"),
        ("less_equal", "小於等於"),
        ("between", "介於"),
        ("is_missing", "是空值"),
        ("is_not_missing", "不是空值"),
    ),
    "boolean": (
        ("is_true", "是"),
        ("is_false", "否"),
        ("is_missing", "是空值"),
        ("is_not_missing", "不是空值"),
    ),
    "choice": (
        ("any_of", "是任一選項"),
        ("is_missing", "是空值"),
        ("is_not_missing", "不是空值"),
    ),
}


@dataclass(frozen=True)
class ColumnProfile:
    """Inferred filter type and optional low-cardinality choices for one field."""

    kind: FilterKind
    choices: tuple[str, ...] = ()


@dataclass(frozen=True)
class FilterRule:
    """One typed comparison against a native source column."""

    column: str
    kind: FilterKind
    operator: str
    value: Any = None
    value2: Any = None


def is_missing_value(value: Any) -> bool:
    """Recognize scalar null values without treating empty containers as null."""
    if value is None:
        return True
    if isinstance(value, (list, tuple, dict, set)):
        return False
    try:
        return bool(pd.isna(value))
    except (TypeError, ValueError):
        return False


def parse_utc_datetime(value: Any) -> datetime | None:
    """Parse a datetime-like value and normalize it to timezone-aware UTC."""
    if is_missing_value(value):
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime.combine(value, datetime.min.time())
    elif isinstance(value, str):
        raw = value.strip()
        if raw.endswith("Z"):
            raw = f"{raw[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(raw)
        except ValueError:
            return None
    else:
        return None

    try:
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def parse_number(value: Any) -> Decimal | None:
    """Parse a finite numeric value without treating booleans as integers."""
    if is_missing_value(value) or isinstance(value, (bool, np.bool_)):
        return None
    try:
        number = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return None
    return number if number.is_finite() else None


def _is_numeric_value(value: Any) -> bool:
    return (
        not isinstance(value, (bool, np.bool_))
        and (isinstance(value, (Real, Decimal, np.number)))
    )


def _searchable_text(value: Any) -> str:
    if is_missing_value(value):
        return ""
    if isinstance(value, (dict, list, tuple)):
        try:
            return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        except (TypeError, ValueError):
            return str(value)
    return str(value)


def infer_column_profiles(
    rows: Sequence[dict[str, Any]],
    columns: Sequence[str],
) -> dict[str, ColumnProfile]:
    """Infer conservative filter types from one source's currently visible rows.

    Numeric-looking strings stay text, raw epochs stay numeric, and UTC strings are
    recognized as dates only when their field name carries a ``_UTC`` suffix.
    """
    profiles: dict[str, ColumnProfile] = {}
    for column in columns:
        present = [
            row.get(column)
            for row in rows
            if not is_missing_value(row.get(column))
        ]

        if not present:
            profiles[column] = ColumnProfile(
                "datetime" if column.casefold().endswith("_utc") else "text"
            )
            continue

        if all(isinstance(value, (bool, np.bool_)) for value in present):
            profiles[column] = ColumnProfile("boolean")
            continue

        if all(_is_numeric_value(value) for value in present):
            profiles[column] = ColumnProfile("number")
            continue

        has_utc_suffix = column.casefold().endswith("_utc")
        all_datetime = all(parse_utc_datetime(value) is not None for value in present)
        if has_utc_suffix and all_datetime:
            profiles[column] = ColumnProfile("datetime")
            continue

        if any(isinstance(value, (dict, list, tuple)) for value in present):
            profiles[column] = ColumnProfile("structured")
            continue

        if all(isinstance(value, str) for value in present):
            choices = tuple(dict.fromkeys(value for value in present if value.strip()))
            low_cardinality = (
                len(present) >= 5
                and 1 < len(choices) <= 50
                and len(choices) / len(present) <= 0.5
            )
            profiles[column] = ColumnProfile(
                "choice" if low_cardinality else "text",
                choices if low_cardinality else (),
            )
            continue

        profiles[column] = ColumnProfile("text")
    return profiles


def _rule_matches(value: Any, rule: FilterRule) -> bool:
    operator = rule.operator
    if operator == "is_missing":
        return is_missing_value(value)
    if operator == "is_not_missing":
        return not is_missing_value(value)
    if is_missing_value(value):
        return False

    if operator == "is_blank":
        return isinstance(value, str) and not value.strip()
    if operator == "is_not_blank":
        return isinstance(value, str) and bool(value.strip())

    if rule.kind in ("text", "structured"):
        text_value = _searchable_text(value).casefold()
        needle = str(rule.value or "").casefold()
        if operator == "contains":
            return needle in text_value
        if operator == "equals":
            return text_value == needle
        if operator == "starts_with":
            return text_value.startswith(needle)
        raise ValueError(f"Unsupported text filter operator: {operator}")

    if rule.kind == "choice":
        selected = rule.value if isinstance(rule.value, (list, tuple, set)) else [rule.value]
        if operator == "any_of":
            return value in selected
        raise ValueError(f"Unsupported choice filter operator: {operator}")

    if rule.kind == "boolean":
        if not isinstance(value, (bool, np.bool_)):
            return False
        if operator == "is_true":
            return bool(value)
        if operator == "is_false":
            return not bool(value)
        raise ValueError(f"Unsupported boolean filter operator: {operator}")

    if rule.kind == "number":
        number = parse_number(value)
        target = parse_number(rule.value)
        if number is None or target is None:
            return False
        if operator == "equals":
            return number == target
        if operator == "greater_than":
            return number > target
        if operator == "greater_equal":
            return number >= target
        if operator == "less_than":
            return number < target
        if operator == "less_equal":
            return number <= target
        if operator == "between":
            upper = parse_number(rule.value2)
            return upper is not None and target <= number <= upper
        raise ValueError(f"Unsupported numeric filter operator: {operator}")

    if rule.kind == "datetime":
        current = parse_utc_datetime(value)
        target_datetime = parse_utc_datetime(rule.value)
        if current is None or target_datetime is None:
            return False
        if operator == "before":
            return current < target_datetime
        if operator == "after":
            return current > target_datetime
        if operator == "between":
            upper_datetime = parse_utc_datetime(rule.value2)
            return (
                upper_datetime is not None
                and target_datetime <= current <= upper_datetime
            )
        raise ValueError(f"Unsupported datetime filter operator: {operator}")

    raise ValueError(f"Unsupported filter kind: {rule.kind}")


def filter_dataframe(
    frame: pd.DataFrame,
    keyword: str = "",
    rules: Sequence[FilterRule] = (),
    match_mode: Literal["all", "any"] = "all",
) -> pd.DataFrame:
    """Filter a source-local DataFrame without mutating its rows or columns."""
    if match_mode not in ("all", "any"):
        raise ValueError("match_mode must be 'all' or 'any'")

    mask = pd.Series(True, index=frame.index, dtype=bool)
    query = keyword.strip().casefold()
    if query and not frame.empty:
        keyword_mask = pd.Series(False, index=frame.index, dtype=bool)
        for column in frame.columns:
            values = frame[column].map(_searchable_text).str.casefold()
            keyword_mask |= values.str.contains(query, regex=False, na=False)
        mask &= keyword_mask

    if rules:
        rule_masks: list[pd.Series] = []
        for rule in rules:
            if rule.column not in frame.columns:
                continue
            rule_masks.append(
                frame[rule.column].map(lambda value: _rule_matches(value, rule))
            )
        if rule_masks:
            combined = pd.concat(rule_masks, axis=1)
            advanced_mask = (
                combined.all(axis=1) if match_mode == "all" else combined.any(axis=1)
            )
            mask &= advanced_mask

    return frame.loc[mask]
