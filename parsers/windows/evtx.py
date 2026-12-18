"""Windows Event Logs (.evtx) reader with optional ``python-evtx`` support."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import open_file_readonly_safe
from parsers.common import build_error_result, build_ok_result, scan_candidate_paths


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for Windows Event Logs (``.evtx``)."""
    logs_dir = Path("C:\\") / "Windows" / "System32" / "winevt" / "Logs"
    return SourceDescriptor(
        os_type="windows",
        source_id="windows_evtx",
        name="Event Logs (.evtx 系統/安全日誌)",
        description="Windows System / Security / Application 等事件紀錄（時間、EventID、Provider、Level）。",
        default_paths=[
            str(logs_dir / "System.evtx"),
            str(logs_dir / "Security.evtx"),
            str(logs_dir / "Application.evtx"),
        ],
        supported_formats=[".evtx"],
        requires_admin=True,
    )


def scan_default_paths() -> ScanResult:
    """Scan default Windows Event Log paths."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def _parse_evtx_xml(xml_str: str, evtx_name: str) -> dict[str, Any]:
    root = ET.fromstring(xml_str)
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    sys_el = root.find("e:System", ns)
    event_id = ""
    level = ""
    provider = ""
    time_created = ""
    computer = ""
    if sys_el is not None:
        eid_el = sys_el.find("e:EventID", ns)
        lvl_el = sys_el.find("e:Level", ns)
        prov_el = sys_el.find("e:Provider", ns)
        tc_el = sys_el.find("e:TimeCreated", ns)
        comp_el = sys_el.find("e:Computer", ns)
        event_id = eid_el.text if eid_el is not None and eid_el.text else ""
        level = lvl_el.text if lvl_el is not None and lvl_el.text else ""
        provider = prov_el.attrib.get("Name", "") if prov_el is not None else ""
        time_created = tc_el.attrib.get("SystemTime", "") if tc_el is not None else ""
        computer = comp_el.text if comp_el is not None and comp_el.text else ""

    return {
        "時間_UTC": time_created,
        "日誌來源": evtx_name,
        "EventID": event_id,
        "層級": level,
        "Provider": provider,
        "主機名稱": computer,
        "XML摘要": xml_str[:400],
    }


def read_evtx(path: str | Path | None = None, limit: int = 500) -> ReadResult:
    """Read Windows ``.evtx`` file(s) using optional ``python-evtx`` with graceful fallback."""
    desc = get_source_descriptor()
    targets = [Path(path)] if path is not None else [Path(p) for p in desc.default_paths]

    try:
        from Evtx.Evtx import Evtx  # type: ignore[import-not-found]
    except ImportError:
        return build_error_result(
            desc,
            str(targets[0]),
            "未安裝選用套件 python-evtx；請執行 `uv add python-evtx` 後再解析 .evtx 檔案。",
            status_override="missing_dependency",
        )

    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    first_err: Exception | None = None

    for evtx_file in targets:
        try:
            with open_file_readonly_safe(evtx_file) as (readable_path, _copy_info):
                with Evtx(str(readable_path)) as log:
                    for record in log.records():
                        rows.append(_parse_evtx_xml(record.xml(), evtx_file.name))
                        if len(rows) >= limit:
                            break
        except Exception as exc:  # noqa: BLE001
            if first_err is None:
                first_err = exc
            warnings.append(f"{evtx_file.name}: {exc}")

    if rows:
        return build_ok_result(desc, str(targets[0]), rows, warnings=warnings)
    if first_err is not None:
        return build_error_result(desc, str(targets[0]), first_err, warnings=warnings)
    return build_ok_result(desc, str(targets[0]), [], warnings=warnings)
