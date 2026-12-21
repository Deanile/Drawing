"""macOS FSEvents (DLS) and Biome ``SEGB`` best-effort readers (experimental).

This module is deliberately dependency-free (standard library only) and treats
all artifacts as untrusted binary input:

* **FSEvents** — reads ``.fseventsd`` log files. Files are typically
  multi-member GZIP streams containing one or more DLS pages (``1SLD``,
  ``2SLD`` or ``3SLD``). The on-disk records do not carry a per-event
  timestamp; the log file modification time is reported separately as an
  approximate time reference.
* **Biome SEGB** — reads ``SEGB`` v1 (56-byte header, ``SEGB`` at offset 52)
  and v2 (32-byte header, ``SEGB`` at offset 0) containers used by macOS/iOS
  Biome. Payloads are usually Protobuf messages without a published schema,
  so the reader performs a lossless, schemaless wire-format decode and keeps
  the raw payload hex alongside best-effort extracted fields.

Both formats are marked ``experimental``. When a path is a directory, files are
discovered read-only and only recognized FSEvents/SEGB files are parsed.
"""

from __future__ import annotations

import base64
import json
import math
import plistlib
import re
import struct
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import coredata_to_utc, get_permission_hint, probe_path_access
from parsers.common import (
    build_error_result,
    build_ok_result,
    format_utc_iso,
    scan_candidate_paths,
)

_SEGB_MAGIC = b"SEGB"
_SEGB_V1_HEADER_LEN = 56
_SEGB_V1_RECORD_HEADER_LEN = 32
_SEGB_V1_ALIGN = 8
_SEGB_V2_HEADER_LEN = 32
_SEGB_V2_ENTRY_PREFIX_LEN = 8
_SEGB_V2_TRAILER_ENTRY_LEN = 16
_SEGB_V2_ALIGN = 4

_FSEVENTS_SIGNATURES = (b"1SLD", b"2SLD", b"3SLD")
_FSEVENTS_FIXED_TAIL_LEN = {1: 12, 2: 20, 3: 24}

_STATE_LABELS: dict[int, str] = {
    1: "Written",
    3: "Deleted",
    4: "Unknown",
}

# On-disk FSEvents flag bits (see libyal dtformats / Plaso / mac_apt research).
_FSEVENT_FLAG_LABELS: dict[int, str] = {
    0x00000001: "Created",
    0x00000002: "Removed",
    0x00000004: "InodeMetadataModified",
    0x00000008: "Renamed",
    0x00000010: "Modified",
    0x00000020: "Exchange",
    0x00000040: "FinderInfoModified",
    0x00000080: "DirectoryCreated",
    0x00000100: "PermissionChanged",
    0x00000200: "XAttrModified",
    0x00000400: "XAttrRemoved",
    0x00000800: "DocumentIDCreated",
    0x00001000: "DocumentIDChanged",
    0x00002000: "UnmountPending",
    0x00004000: "ItemCloned",
    0x00010000: "ModeClone",
    0x00020000: "TruncatedPath",
    0x00040000: "RemoteDirEvent",
    0x00080000: "LastHardLinkRemoved",
    0x00100000: "IsHardLink",
    0x00400000: "IsSymbolicLink",
    0x00800000: "IsFile",
    0x01000000: "IsDirectory",
    0x02000000: "Mount",
    0x04000000: "Unmount",
    0x20000000: "EndOfTransaction",
}

_FSEVENT_TYPE_BITS: tuple[tuple[int, str], ...] = (
    (0x00800000, "File"),
    (0x01000000, "Folder"),
    (0x00100000, "HardLink"),
    (0x00400000, "SymbolicLink"),
)
_FSEVENT_TYPE_FLAG_MASK = sum(bit for bit, _ in _FSEVENT_TYPE_BITS)

_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+$")
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_PRINTABLE_CONTROL_CHARS = {"\t", "\n", "\r"}

_PROTO_MAX_DEPTH = 10
_PROTO_MAX_FIELDS = 20000
_DEFAULT_MAX_FILES = 1000


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS FSEvents / Biome SEGB (experimental)."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_fsevents_biome",
        name="FSEvents / Biome SEGB (實驗性)",
        description=(
            "實驗性唯讀解析 macOS FSEvents DLS 日誌（1SLD/2SLD/3SLD、多成員 GZIP）"
            "與 Biome SEGB v1/v2 容器（Protobuf 動態解碼）；通常需要 Full Disk Access。"
        ),
        default_paths=[
            str(Path("/.fseventsd")),
            str(Path("/System/Volumes/Data/.fseventsd")),
            str(Path.home() / "Library" / "Biome"),
            str(Path("/private/var/db/biome")),
        ],
        supported_formats=[".segb", "fseventsd", ".gz"],
        requires_full_disk_access=True,
        experimental=True,
    )


def scan_default_paths() -> ScanResult:
    """Check presence and readability of default FSEvents / Biome directories."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------


def _safe_utc_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return format_utc_iso(value)


def _cocoa_raw_to_utc(raw: float | None) -> datetime | None:
    """Convert a raw Cocoa/Mac Absolute Time double to UTC, tolerating bad values."""
    if raw is None:
        return None
    try:
        numeric = float(raw)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(numeric):
        return None
    # Reasonable range: 1970-ish to 2100-ish in Cocoa seconds.
    if numeric < -978307200.0 or numeric > 4_102_444_800.0:
        return None
    try:
        return coredata_to_utc(numeric)
    except (OverflowError, OSError, ValueError):
        return None


def _file_mtime_utc(path: Path) -> datetime | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    except OSError:
        return None


def _align_up(value: int, alignment: int) -> int:
    remainder = value % alignment
    return value if remainder == 0 else value + (alignment - remainder)


def _read_file_bytes(path: Path) -> bytes:
    """Read a binary artifact strictly read-only."""
    with path.open("rb") as handle:
        return handle.read()


def _decompress_gzip_members(data: bytes, warnings: list[str]) -> bytes:
    """Decompress concatenated GZIP members while tolerating trailing garbage."""
    if not data.startswith(b"\x1f\x8b"):
        return data

    output = bytearray()
    remaining = data
    member_count = 0
    while remaining:
        if remaining[:2] != b"\x1f\x8b":
            warnings.append(
                f"GZIP 串流後方有 {len(remaining)} bytes 非 gzip 資料，已忽略。"
            )
            break
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            chunk = decompressor.decompress(remaining)
            chunk += decompressor.flush()
        except zlib.error as exc:
            warnings.append(f"GZIP 解壓縮失敗（已解出 {len(output)} bytes）：{exc}")
            break

        output.extend(chunk)
        member_count += 1
        unused = decompressor.unused_data
        if not unused:
            break
        if len(unused) >= len(remaining):
            warnings.append("GZIP 成員解析未前進，停止以避免無限迴圈。")
            break
        remaining = unused

    if member_count > 1:
        warnings.append(f"FSEvents/GZIP 檔案包含 {member_count} 個 GZIP 成員，已合併解析。")
    return bytes(output)


def _classify_artifact(data: bytes, warnings: list[str]) -> tuple[str | None, bytes]:
    """Identify artifact kind from bytes, returning ``(kind, uncompressed_data)``."""
    if len(data) >= _SEGB_V2_HEADER_LEN and data[:4] == _SEGB_MAGIC:
        return "segb_v2", data
    if len(data) >= _SEGB_V1_HEADER_LEN and data[52:56] == _SEGB_MAGIC:
        return "segb_v1", data

    candidate = data
    if data.startswith(b"\x1f\x8b"):
        candidate = _decompress_gzip_members(data, warnings)

    if candidate[:4] in _FSEVENTS_SIGNATURES:
        return "fsevents", candidate
    return None, data


# ---------------------------------------------------------------------------
# FSEvents parsing
# ---------------------------------------------------------------------------


def _fsevent_flag_labels(flags: int) -> list[str]:
    labels: list[str] = []
    for bit, label in _FSEVENT_FLAG_LABELS.items():
        if flags & bit:
            labels.append(label)
    return labels


def _fsevent_action_labels(flags: int) -> list[str]:
    action_labels: list[str] = []
    for bit, label in _FSEVENT_FLAG_LABELS.items():
        if bit & _FSEVENT_TYPE_FLAG_MASK:
            continue
        if flags & bit:
            action_labels.append(label)
    return action_labels


def _fsevent_item_types(flags: int) -> list[str]:
    return [label for bit, label in _FSEVENT_TYPE_BITS if flags & bit]


def parse_fsevents_bytes(
    data: bytes,
    source_file: str = "<bytes>",
    file_mtime: datetime | None = None,
    warnings: list[str] | None = None,
    max_rows: int | None = None,
) -> list[dict[str, Any]]:
    """Parse FSEvents DLS pages from a raw or multi-member GZIP byte buffer.

    Args:
        data: Raw file bytes (optionally GZIP-compressed).
        source_file: Display path of the source log file.
        file_mtime: Log file modification time (used as approximate time clue).
        warnings: Optional list collecting non-fatal parse warnings.
        max_rows: Optional cap on emitted rows.

    Returns:
        List of native FSEvents rows preserving event ID, flags, path, node ID,
        UID, DLS version and offsets.
    """
    warn = warnings if warnings is not None else []
    decompressed = _decompress_gzip_members(data, warn)
    if decompressed[:4] not in _FSEVENTS_SIGNATURES:
        raise ValueError(
            f"不是 FSEvents DLS 頁面（簽章：{decompressed[:4]!r}，來源：{source_file}）"
        )

    rows: list[dict[str, Any]] = []
    mtime_iso = _safe_utc_iso(file_mtime)
    n = len(decompressed)
    page_offset = 0
    page_index = 0

    while page_offset + 12 <= n:
        signature = decompressed[page_offset : page_offset + 4]
        if signature not in _FSEVENTS_SIGNATURES:
            if any(decompressed[page_offset:]):
                warn.append(
                    f"{source_file}: 偏移 {page_offset} 遇到未知 DLS 簽章 "
                    f"{signature!r}，停止解析。"
                )
            break

        version = int(chr(signature[0]))
        page_size = struct.unpack_from("<I", decompressed, page_offset + 8)[0]
        if page_size < 12:
            warn.append(
                f"{source_file}: 頁面 {page_index} 大小異常 ({page_size})，停止解析。"
            )
            break

        page_end = page_offset + page_size
        if page_end > n:
            warn.append(
                f"{source_file}: 頁面 {page_index} 宣告大小 {page_size} 超過資料結尾，"
                "已解析截斷部分。"
            )
            page_end = n

        tail_len = _FSEVENTS_FIXED_TAIL_LEN[version]
        record_offset = page_offset + 12
        page_stopped = False

        while record_offset < page_end:
            if max_rows is not None and len(rows) >= max_rows:
                warn.append(f"{source_file}: 已達 FSEvents 筆數上限 {max_rows}。")
                return rows

            nul_pos = decompressed.find(b"\x00", record_offset, page_end)
            if nul_pos == -1:
                if any(decompressed[record_offset:page_end]):
                    warn.append(
                        f"{source_file}: DLS v{version} 頁面 {page_index} 偏移 "
                        f"{record_offset} 找不到路徑終止字元，停止該頁解析。"
                    )
                page_stopped = True
                break

            path_bytes = decompressed[record_offset:nul_pos]
            fields_start = nul_pos + 1
            if fields_start + tail_len > page_end:
                warn.append(
                    f"{source_file}: DLS v{version} 頁面 {page_index} 紀錄資料被截斷"
                    f"（偏移 {record_offset}）。"
                )
                page_stopped = True
                break

            if version == 1:
                event_id, flags = struct.unpack_from("<QI", decompressed, fields_start)
                node_id: int | None = None
                uid: int | None = None
            elif version == 2:
                event_id, flags, node_id = struct.unpack_from(
                    "<QIq", decompressed, fields_start
                )
                uid = None
            else:
                event_id, flags, node_id, uid = struct.unpack_from(
                    "<QIqi", decompressed, fields_start
                )

            next_offset = fields_start + tail_len
            if (
                not path_bytes
                and event_id == 0
                and flags == 0
                and (node_id in (None, 0))
                and (uid in (None, 0))
            ):
                page_stopped = True
                break

            path_text = path_bytes.decode("utf-8", errors="replace")
            flag_labels = _fsevent_flag_labels(flags)
            action_labels = _fsevent_action_labels(flags)
            item_types = _fsevent_item_types(flags)

            rows.append(
                {
                    "來源類型": "FSEvents",
                    "日誌版本": f"DLS v{version}",
                    "事件ID": event_id,
                    "事件ID_Hex": f"{event_id:016X}",
                    "事件動作": "|".join(action_labels) if action_labels else "None",
                    "事件旗標": "|".join(flag_labels) if flag_labels else "None",
                    "旗標_Hex": f"0x{flags:08X}",
                    "旗標原始值": flags,
                    "項目類型": "|".join(item_types) if item_types else None,
                    "檔案路徑": path_text,
                    "檔案系統節點ID": node_id,
                    "使用者ID": uid,
                    "來源日誌檔": source_file,
                    "頁面索引": page_index,
                    "頁面偏移": page_offset,
                    "紀錄偏移": record_offset,
                    "日誌檔修改時間_UTC": mtime_iso,
                }
            )
            record_offset = next_offset

        if page_stopped:
            # Move to the declared next page if possible; malformed tail is skipped.
            pass
        page_index += 1
        if page_offset + page_size > n:
            break
        page_offset += page_size

    return rows


# ---------------------------------------------------------------------------
# Schemaless Protobuf decoding for Biome SEGB payloads
# ---------------------------------------------------------------------------


@dataclass
class _ProtoField:
    number: int
    wire_type: int
    value: Any
    raw: bytes | None = None
    text: str | None = None
    message: list["_ProtoField"] | None = None
    plist_value: Any = None


@dataclass
class _ProtoMessage:
    fields: list[_ProtoField] = field(default_factory=list)
    error: str | None = None


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("overlong varint")
    raise ValueError("truncated varint")


def _try_printable_utf8(raw: bytes) -> str | None:
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    for char in text:
        if ord(char) < 0x20 and char not in _PRINTABLE_CONTROL_CHARS:
            return None
    return text


def _looks_like_proto_message(message: _ProtoMessage, raw: bytes) -> bool:
    if message.error is not None or not message.fields:
        return False
    if any(f.number < 1 or f.number > 536_870_911 for f in message.fields):
        return False
    if len(message.fields) == 1 and message.fields[0].wire_type == 0 and len(raw) <= 2:
        return False
    return True


def _decode_protobuf(buf: bytes, depth: int = 0) -> _ProtoMessage:
    """Decode a Protobuf wire-format buffer into a tolerant message structure."""
    message = _ProtoMessage()
    pos = 0
    try:
        while pos < len(buf):
            tag, pos = _read_varint(buf, pos)
            field_number = tag >> 3
            wire_type = tag & 0x07
            if field_number < 1 or field_number > 536_870_911:
                raise ValueError(f"invalid field number {field_number}")
            if len(message.fields) >= _PROTO_MAX_FIELDS:
                raise ValueError("too many protobuf fields")

            if wire_type == 0:
                value, pos = _read_varint(buf, pos)
                message.fields.append(_ProtoField(field_number, wire_type, value))
            elif wire_type == 1:
                if pos + 8 > len(buf):
                    raise ValueError("truncated fixed64")
                raw_fixed = buf[pos : pos + 8]
                pos += 8
                message.fields.append(
                    _ProtoField(field_number, wire_type, raw_fixed, raw=raw_fixed)
                )
            elif wire_type == 2:
                length, pos = _read_varint(buf, pos)
                if length < 0 or pos + length > len(buf):
                    raise ValueError("truncated length-delimited field")
                raw_value = buf[pos : pos + length]
                pos += length
                proto_field = _ProtoField(field_number, wire_type, raw_value, raw=raw_value)
                _interpret_length_field(proto_field, depth)
                message.fields.append(proto_field)
            elif wire_type == 5:
                if pos + 4 > len(buf):
                    raise ValueError("truncated fixed32")
                raw_fixed = buf[pos : pos + 4]
                pos += 4
                message.fields.append(
                    _ProtoField(field_number, wire_type, raw_fixed, raw=raw_fixed)
                )
            else:
                raise ValueError(f"unsupported wire type {wire_type}")
    except (ValueError, struct.error) as exc:
        message.error = str(exc)
    return message


def _interpret_length_field(proto_field: _ProtoField, depth: int) -> None:
    raw = proto_field.raw or b""

    if raw.startswith(b"bplist00"):
        try:
            proto_field.plist_value = plistlib.loads(raw)
            return
        except Exception:  # noqa: BLE001 - malformed plist falls back to bytes
            pass

    text = _try_printable_utf8(raw)
    if text is not None:
        proto_field.text = text
        return

    if depth < _PROTO_MAX_DEPTH and raw:
        nested = _decode_protobuf(raw, depth=depth + 1)
        if _looks_like_proto_message(nested, raw):
            proto_field.message = nested.fields
            return


def _json_safe_plist(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _json_safe_plist(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe_plist(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return {"_hex": bytes(value).hex()}
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, plistlib.UID):
        return {"_uid": value.data}
    return value


def _proto_field_to_jsonable(proto_field: _ProtoField) -> Any:
    if proto_field.wire_type == 0:
        return proto_field.value
    if proto_field.wire_type == 1 and proto_field.raw is not None:
        uint64 = struct.unpack("<Q", proto_field.raw)[0]
        double = struct.unpack("<d", proto_field.raw)[0]
        rendered = {"_uint64": uint64}
        if math.isfinite(double):
            rendered["_double"] = double
        return rendered
    if proto_field.wire_type == 5 and proto_field.raw is not None:
        uint32 = struct.unpack("<I", proto_field.raw)[0]
        float32 = struct.unpack("<f", proto_field.raw)[0]
        rendered = {"_uint32": uint32}
        if math.isfinite(float32):
            rendered["_float"] = float32
        return rendered

    if proto_field.plist_value is not None:
        return {"_plist": _json_safe_plist(proto_field.plist_value)}
    if proto_field.message is not None:
        return _proto_message_to_jsonable(proto_field.message)
    if proto_field.text is not None:
        return proto_field.text
    if proto_field.raw is not None:
        return {
            "_hex": proto_field.raw.hex(),
            "_base64": base64.b64encode(proto_field.raw).decode("ascii"),
        }
    return None


def _proto_message_to_jsonable(fields: list[_ProtoField]) -> dict[str, Any]:
    grouped: dict[str, list[Any]] = {}
    for proto_field in fields:
        key = str(proto_field.number)
        grouped.setdefault(key, []).append(_proto_field_to_jsonable(proto_field))
    return {
        key: values[0] if len(values) == 1 else values
        for key, values in grouped.items()
    }


def _collect_proto_strings(fields: list[_ProtoField], acc: list[str] | None = None) -> list[str]:
    strings = acc if acc is not None else []
    for proto_field in fields:
        if proto_field.text is not None:
            strings.append(proto_field.text)
        if proto_field.message is not None:
            _collect_proto_strings(proto_field.message, strings)
        if proto_field.plist_value is not None:
            _collect_plist_strings(proto_field.plist_value, strings)
    return strings


def _collect_plist_strings(value: Any, acc: list[str]) -> None:
    if isinstance(value, str):
        acc.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                acc.append(key)
            _collect_plist_strings(item, acc)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _collect_plist_strings(item, acc)


def _extract_top_level_double(fields: list[_ProtoField], number: int) -> float | None:
    for proto_field in fields:
        if proto_field.number != number or proto_field.wire_type != 1:
            continue
        if proto_field.raw is None:
            continue
        try:
            value = struct.unpack("<d", proto_field.raw)[0]
        except struct.error:
            continue
        if math.isfinite(value):
            return value
    return None


def _decode_segb_payload(payload: bytes) -> dict[str, Any]:
    """Best-effort interpretation of one SEGB Protobuf payload."""
    result: dict[str, Any] = {
        "stream": None,
        "event_start": None,
        "event_end": None,
        "bundle_id": None,
        "url": None,
        "strings": [],
        "json": None,
        "summary": None,
    }
    if not payload or not any(payload):
        return result

    plain_text = _try_printable_utf8(payload)
    if plain_text is not None and len(payload) <= 4096:
        result["strings"] = [plain_text]
        result["summary"] = plain_text
        return result

    message = _decode_protobuf(payload)
    if message.error is not None and not message.fields:
        return result

    fields = message.fields
    jsonable = _proto_message_to_jsonable(fields)
    if message.error:
        jsonable["_error"] = message.error
    result["json"] = json.dumps(jsonable, ensure_ascii=False, sort_keys=True)

    strings = _collect_proto_strings(fields)
    # Stable de-duplication while preserving encounter order.
    unique_strings: list[str] = []
    seen: set[str] = set()
    for item in strings:
        if item and item not in seen:
            seen.add(item)
            unique_strings.append(item)
    result["strings"] = unique_strings

    for proto_field in fields:
        if proto_field.number == 1 and proto_field.text:
            candidate = proto_field.text.strip()
            if candidate:
                result["stream"] = candidate
                break

    start_raw = _extract_top_level_double(fields, 2)
    end_raw = _extract_top_level_double(fields, 3)
    start_dt = _cocoa_raw_to_utc(start_raw)
    end_dt = _cocoa_raw_to_utc(end_raw)
    result["event_start"] = _safe_utc_iso(start_dt)
    result["event_end"] = _safe_utc_iso(end_dt)

    for text in unique_strings:
        if result["url"] is None and _URL_RE.match(text):
            result["url"] = text
        if (
            result["bundle_id"] is None
            and len(text) <= 255
            and " " not in text
            and not text.startswith("/")
            and "://" not in text
            and _BUNDLE_ID_RE.match(text)
            and any(part[:1].islower() for part in text.split("."))
        ):
            result["bundle_id"] = text

    if unique_strings:
        result["summary"] = " | ".join(unique_strings[:8])
    elif result["stream"]:
        result["summary"] = result["stream"]
    return result


# ---------------------------------------------------------------------------
# SEGB container parsing
# ---------------------------------------------------------------------------


def _derive_stream_dir(path: Path) -> str:
    """Best-effort extraction of Biome stream name from its filesystem path."""
    parts = path.parts
    if "streams" in parts:
        idx = parts.index("streams")
        tail = list(parts[idx + 1 :])
        if tail and tail[0] in ("public", "restricted"):
            tail = tail[1:]
        if tail:
            return tail[0]
    return ""


def _segb_state_label(state_raw: int) -> str:
    return _STATE_LABELS.get(state_raw, f"Unknown({state_raw})")


def _segb_row(
    *,
    version: str,
    source_path: Path,
    stream_dir: str,
    record_offset: int,
    state_raw: int,
    ts1_raw: float | None,
    ts2_raw: float | None,
    payload: bytes,
    crc_stored: int | None,
    crc_calc: int | None,
) -> dict[str, Any]:
    ts1_dt = _cocoa_raw_to_utc(ts1_raw)
    ts2_dt = _cocoa_raw_to_utc(ts2_raw)
    decoded = _decode_segb_payload(payload)
    state_label = _segb_state_label(state_raw)

    if crc_stored is None or crc_calc is None:
        crc_ok: bool | None = None
    elif crc_stored == 0 and not any(payload):
        crc_ok = None
    else:
        crc_ok = crc_stored == crc_calc

    notes: list[str] = []
    if state_raw == 3:
        notes.append("狀態為 Deleted（已刪除紀錄；payload 通常已清零）")
    if state_raw not in _STATE_LABELS:
        notes.append(f"未知狀態值 {state_raw}")
    if crc_ok is False:
        notes.append("CRC32 不符（payload 可能損毀或被改寫）")

    event_time = decoded["event_start"] or decoded["event_end"]
    stream_name = decoded["stream"] or stream_dir or None

    return {
        "來源類型": "Biome SEGB",
        "SEGB版本": version,
        "來源檔案": str(source_path),
        "Stream目錄": stream_dir or None,
        "Stream": stream_name,
        "紀錄偏移": record_offset,
        "狀態": state_label,
        "狀態原始值": state_raw,
        "寫入時間1_UTC": _safe_utc_iso(ts1_dt),
        "寫入時間2_UTC": _safe_utc_iso(ts2_dt),
        "原始CoreData時間1": ts1_raw,
        "原始CoreData時間2": ts2_raw,
        "事件時間_UTC": event_time,
        "事件開始時間_UTC": decoded["event_start"],
        "事件結束時間_UTC": decoded["event_end"],
        "Payload長度": len(payload),
        "CRC32儲存值": f"0x{crc_stored:08X}" if crc_stored is not None else None,
        "CRC32計算值": f"0x{crc_calc:08X}" if crc_calc is not None else None,
        "CRC相符": crc_ok,
        "BundleID": decoded["bundle_id"],
        "URL": decoded["url"],
        "Protobuf字串": " | ".join(decoded["strings"]) if decoded["strings"] else None,
        "Protobuf摘要": decoded["summary"],
        "Protobuf欄位": decoded["json"],
        "Payload_Hex": payload.hex() if payload else "",
        "備註": "；".join(notes) if notes else None,
    }


def parse_segb_bytes(
    data: bytes,
    source_path: str | Path = "<bytes>",
    warnings: list[str] | None = None,
    max_rows: int | None = None,
) -> list[dict[str, Any]]:
    """Parse SEGB v1 or v2 container bytes into native row dictionaries.

    Args:
        data: Complete SEGB file bytes.
        source_path: Original file path used for provenance columns.
        warnings: Optional warning accumulator.
        max_rows: Optional row cap.

    Returns:
        List of native SEGB record rows with container metadata, CRC status,
        timestamps, and best-effort decoded Protobuf fields.

    Raises:
        ValueError: If the buffer does not match a supported SEGB version.
    """
    warn = warnings if warnings is not None else []
    path_obj = Path(source_path) if not isinstance(source_path, Path) else source_path
    stream_dir = _derive_stream_dir(path_obj)
    source_display = str(source_path)

    if len(data) >= _SEGB_V2_HEADER_LEN and data[:4] == _SEGB_MAGIC:
        return _parse_segb_v2(
            data,
            path_obj,
            stream_dir,
            source_display,
            warn,
            max_rows=max_rows,
        )
    if len(data) >= _SEGB_V1_HEADER_LEN and data[52:56] == _SEGB_MAGIC:
        return _parse_segb_v1(
            data,
            path_obj,
            stream_dir,
            source_display,
            warn,
            max_rows=max_rows,
        )
    raise ValueError(
        f"不是 SEGB v1/v2 容器（開頭 {data[:4]!r}，偏移52 {data[52:56]!r}）"
    )


def _parse_segb_v1(
    data: bytes,
    source_path: Path,
    stream_dir: str,
    source_display: str,
    warnings: list[str],
    max_rows: int | None,
) -> list[dict[str, Any]]:
    end_of_data = struct.unpack_from("<I", data, 0)[0]
    if end_of_data < _SEGB_V1_HEADER_LEN:
        warnings.append(
            f"{source_display}: SEGB v1 end-of-data offset {end_of_data} 小於檔頭，"
            "改用檔案長度。"
        )
        end_of_data = len(data)
    elif end_of_data > len(data):
        warnings.append(
            f"{source_display}: SEGB v1 end-of-data offset {end_of_data} 超過檔案長度 "
            f"{len(data)}（可能被截斷），僅解析現有資料。"
        )
        end_of_data = len(data)

    rows: list[dict[str, Any]] = []
    pos = _SEGB_V1_HEADER_LEN
    while pos + _SEGB_V1_RECORD_HEADER_LEN <= end_of_data:
        if max_rows is not None and len(rows) >= max_rows:
            warnings.append(f"{source_display}: 已達 SEGB 筆數上限 {max_rows}。")
            break

        (
            record_length,
            state_raw,
            ts1_raw,
            ts2_raw,
            crc_stored,
            _unknown,
        ) = struct.unpack_from("<iiddIi", data, pos)

        if (
            record_length == 0
            and state_raw == 0
            and ts1_raw == 0.0
            and ts2_raw == 0.0
            and crc_stored == 0
        ):
            break

        payload_start = pos + _SEGB_V1_RECORD_HEADER_LEN
        payload_end = payload_start + record_length
        if record_length < 0 or payload_end > end_of_data:
            warnings.append(
                f"{source_display}: SEGB v1 紀錄偏移 {pos} 長度異常 "
                f"({record_length})，停止解析。"
            )
            break

        payload = data[payload_start:payload_end]
        crc_calc = zlib.crc32(payload) & 0xFFFFFFFF
        rows.append(
            _segb_row(
                version="v1",
                source_path=source_path,
                stream_dir=stream_dir,
                record_offset=pos,
                state_raw=state_raw,
                ts1_raw=ts1_raw,
                ts2_raw=ts2_raw,
                payload=payload,
                crc_stored=crc_stored,
                crc_calc=crc_calc,
            )
        )
        pos = _align_up(payload_end, _SEGB_V1_ALIGN)
    return rows


def _parse_segb_v2(
    data: bytes,
    source_path: Path,
    stream_dir: str,
    source_display: str,
    warnings: list[str],
    max_rows: int | None,
) -> list[dict[str, Any]]:
    if len(data) < _SEGB_V2_HEADER_LEN:
        raise ValueError("SEGB v2 檔頭不足 32 bytes")

    magic, entries_count, _creation_raw, _padding = struct.unpack_from(
        "<4sid16s", data, 0
    )
    if magic != _SEGB_MAGIC:
        raise ValueError(f"SEGB v2 magic 不符：{magic!r}")

    max_entries = max(0, (len(data) - _SEGB_V2_HEADER_LEN) // _SEGB_V2_TRAILER_ENTRY_LEN)
    if entries_count < 0 or entries_count > max_entries:
        warnings.append(
            f"{source_display}: SEGB v2 trailer 筆數 {entries_count} 不合理"
            f"（檔案僅能容納 {max_entries} 筆），已截斷處理。"
        )
        entries_count = max_entries

    if entries_count == 0:
        return []

    trailer_start = len(data) - entries_count * _SEGB_V2_TRAILER_ENTRY_LEN
    trailer_entries: list[tuple[int, int, int, float]] = []
    for index in range(entries_count):
        entry_offset = trailer_start + index * _SEGB_V2_TRAILER_ENTRY_LEN
        end_offset, state_raw, ts_raw = struct.unpack_from(
            "<iid", data, entry_offset
        )
        if end_offset <= 0 and state_raw == 0:
            continue
        trailer_entries.append((end_offset, state_raw, entry_offset, ts_raw))

    trailer_entries.sort(key=lambda item: item[0])

    rows: list[dict[str, Any]] = []
    rel_pos = 0
    for end_offset, state_raw, _entry_offset, ts_raw in trailer_entries:
        if max_rows is not None and len(rows) >= max_rows:
            warnings.append(f"{source_display}: 已達 SEGB 筆數上限 {max_rows}。")
            break

        # State 4 represents an empty/unused slot.
        if state_raw == 4:
            continue

        abs_start = _SEGB_V2_HEADER_LEN + rel_pos
        abs_end = _SEGB_V2_HEADER_LEN + end_offset
        if end_offset <= rel_pos or abs_end > len(data):
            warnings.append(
                f"{source_display}: SEGB v2 trailer 指向無效範圍 "
                f"(start={rel_pos}, end={end_offset})，已略過。"
            )
            continue

        entry_raw = data[abs_start:abs_end]
        if len(entry_raw) < _SEGB_V2_ENTRY_PREFIX_LEN:
            warnings.append(
                f"{source_display}: SEGB v2 紀錄本體短於 8 bytes 前綴（偏移 {rel_pos}）。"
            )
            rel_pos = _align_up(end_offset, _SEGB_V2_ALIGN)
            continue

        crc_stored, _unknown = struct.unpack_from("<Ii", entry_raw, 0)
        payload = entry_raw[_SEGB_V2_ENTRY_PREFIX_LEN:]
        crc_calc = zlib.crc32(payload) & 0xFFFFFFFF

        rows.append(
            _segb_row(
                version="v2",
                source_path=source_path,
                stream_dir=stream_dir,
                record_offset=abs_start,
                state_raw=state_raw,
                ts1_raw=ts_raw,
                ts2_raw=None,
                payload=payload,
                crc_stored=crc_stored,
                crc_calc=crc_calc,
            )
        )
        rel_pos = _align_up(end_offset, _SEGB_V2_ALIGN)

    return rows


# ---------------------------------------------------------------------------
# Directory discovery and public reader
# ---------------------------------------------------------------------------


def _discover_regular_files(
    root: Path,
    warnings: list[str],
    max_files: int = _DEFAULT_MAX_FILES,
) -> list[Path]:
    """Breadth/depth-first regular-file discovery without following symlinks."""
    if root.is_file():
        return [root]

    files: list[Path] = []
    stack: list[Path] = [root]
    truncated = False
    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda item: item.name)
        except OSError as exc:
            warnings.append(f"無法列出目錄 {current}：{exc}")
            continue
        subdirs: list[Path] = []
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    subdirs.append(entry)
                elif entry.is_file():
                    if len(files) >= max_files:
                        truncated = True
                        break
                    files.append(entry)
            except OSError as exc:
                warnings.append(f"無法檢查路徑 {entry}：{exc}")
        if truncated:
            break
        stack.extend(reversed(subdirs))

    if truncated:
        warnings.append(f"檔案數量超過上限 {max_files}，僅解析前 {max_files} 個檔案。")
    return files


def _parse_target_file(
    file_path: Path,
    warnings: list[str],
    remaining_rows: int | None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Read and parse one file, returning ``(rows, kind)``."""
    try:
        raw = _read_file_bytes(file_path)
    except PermissionError as exc:
        warnings.append(f"無權限讀取 {file_path}：{exc}")
        return [], None
    except OSError as exc:
        warnings.append(f"無法讀取 {file_path}：{exc}")
        return [], None

    kind, payload = _classify_artifact(raw, warnings)
    if kind is None:
        return [], None

    try:
        if kind == "fsevents":
            rows = parse_fsevents_bytes(
                payload,
                source_file=str(file_path),
                file_mtime=_file_mtime_utc(file_path),
                warnings=warnings,
                max_rows=remaining_rows,
            )
            return rows, kind
        rows = parse_segb_bytes(
            raw,
            source_path=file_path,
            warnings=warnings,
            max_rows=remaining_rows,
        )
        return rows, kind
    except ValueError as exc:
        warnings.append(f"{file_path}: {exc}")
        return [], None


def _resolve_default_target(descriptor: SourceDescriptor) -> Path:
    denied_errors: list[str] = []
    for candidate_str in descriptor.default_paths:
        candidate = Path(candidate_str).expanduser()
        access, err = probe_path_access(candidate)
        if access == "readable":
            return candidate
        if access == "permission_denied":
            denied_errors.append(f"{candidate}: {err or 'Permission denied'}")
    if denied_errors:
        raise PermissionError(
            f"無權限存取 FSEvents / Biome 預設路徑：{'; '.join(denied_errors)}。"
            f"{get_permission_hint('macos')}"
        )
    raise FileNotFoundError(
        "找不到可讀取的 FSEvents / Biome 預設路徑："
        + ", ".join(descriptor.default_paths)
    )


def read_fsevents_biome(
    path: str | Path | None = None,
    limit: int = 5000,
    include_deleted: bool = True,
) -> ReadResult:
    """Read macOS FSEvents logs and/or Biome SEGB files strictly read-only.

    Args:
        path: File or directory to parse. When omitted, the first readable
            default FSEvents/Biome path is used.
        limit: Maximum number of rows returned (clamped to 1..20000).
        include_deleted: Whether to include SEGB records with state ``Deleted``
            (default True, preserving deletion evidence metadata).

    Returns:
        A :class:`ReadResult` with native columns and warnings. Unsupported
        formats and permission errors are reported gracefully.
    """
    desc = get_source_descriptor()
    safe_limit = max(1, min(int(limit), 20000))
    warnings: list[str] = []

    try:
        target = Path(path).expanduser() if path is not None else _resolve_default_target(desc)
    except PermissionError as exc:
        return build_error_result(desc, path, exc)
    except FileNotFoundError as exc:
        return build_error_result(desc, path, exc)

    access, access_err = probe_path_access(target)
    if access == "not_found":
        return build_error_result(
            desc,
            target,
            FileNotFoundError(f"找不到檔案或目錄：{target}"),
        )
    if access == "permission_denied":
        return build_error_result(
            desc,
            target,
            PermissionError(
                f"無權限存取路徑：{target}（{access_err or 'Permission denied'}）。"
                f"{get_permission_hint('macos')}"
            ),
        )
    if access == "error":
        return build_error_result(desc, target, OSError(access_err or "無法存取路徑"))

    rows: list[dict[str, Any]] = []
    recognized_files = 0

    if target.is_file():
        file_rows, kind = _parse_target_file(target, warnings, safe_limit + 1)
        if kind is None:
            if warnings:
                # Distinguish access errors from unrecognized format.
                access, _ = probe_path_access(target)
                if access == "permission_denied":
                    return build_error_result(
                        desc,
                        target,
                        PermissionError(
                            f"無權限讀取檔案：{target}。{get_permission_hint('macos')}"
                        ),
                        warnings=warnings,
                    )
            return build_error_result(
                desc,
                target,
                "尚未支援或無法識別：檔案不是 FSEvents DLS（1SLD/2SLD/3SLD、可為 GZIP）"
                "或 Biome SEGB v1/v2。",
                status_override="unsupported",
                warnings=warnings,
            )
        recognized_files = 1
        rows.extend(file_rows)
    elif target.is_dir():
        files = _discover_regular_files(target, warnings)
        for file_path in files:
            if len(rows) > safe_limit:
                break
            remaining = safe_limit + 1 - len(rows)
            file_rows, kind = _parse_target_file(file_path, warnings, remaining)
            if kind is None:
                continue
            recognized_files += 1
            rows.extend(file_rows)
        if recognized_files == 0:
            return build_error_result(
                desc,
                target,
                "目錄中找不到可解析的 FSEvents DLS 或 Biome SEGB 檔案"
                "（可能無權限、尚無資料或格式不同）。",
                status_override="unsupported",
                warnings=warnings,
            )
    else:
        return build_error_result(
            desc,
            target,
            "路徑不是一般檔案或目錄。",
            status_override="unsupported",
            warnings=warnings,
        )

    if not include_deleted:
        rows = [row for row in rows if row.get("來源類型") != "Biome SEGB" or row.get("狀態原始值") != 3]

    if len(rows) > safe_limit:
        rows = rows[:safe_limit]
        warnings.append(f"已達顯示筆數上限 {safe_limit}，其餘紀錄未列出。")

    if recognized_files:
        warnings.insert(
            0,
            "實驗性功能：FSEvents 紀錄本身不含逐筆時間戳（日誌檔修改時間僅供參考）；"
            "SEGB Protobuf 採無 schema 動態解碼，欄位語意請與原始 Payload_Hex 對照。",
        )

    return build_ok_result(desc, target, rows, warnings=warnings)


__all__ = [
    "get_source_descriptor",
    "parse_fsevents_bytes",
    "parse_segb_bytes",
    "read_fsevents_biome",
    "scan_default_paths",
]
