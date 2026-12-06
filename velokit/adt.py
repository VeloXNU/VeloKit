"""Binary Apple DeviceTree (.adt) inspection for NT01 payloads."""
from __future__ import annotations

import struct
from typing import Any

from . import KitError

ADT_COMPANIONS: dict[str, str] = {
    "RAMDisk": "kernel.macho.initrd",
    "PackedRAMDisk": "kernel.macho.initrd",
    "TrustCache": "kernel.macho.trustcache",
    "GpuAddon": "kernel.macho.gpuaddon",
    "RootPolicies": "kernel.macho.vroot",
}


def inspect_adt_bytes(adt_bytes: bytes) -> dict[str, Any]:
    """Parse binary ADT and extract /chosen/memory-map requirements and window size."""
    size = len(adt_bytes)
    required_map: dict[str, bool] = {
        "kernel.macho.initrd": False,
        "kernel.macho.trustcache": False,
        "kernel.macho.gpuaddon": False,
        "kernel.macho.vroot": False,
    }
    xnu_window_bytes: int | None = None
    has_backbuffer = False
    has_present_trace = False

    def walk(off: int, depth: int, parent_name: str) -> int:
        nonlocal xnu_window_bytes, has_backbuffer, has_present_trace
        if depth > 64 or size - off < 8:
            raise KitError(f"Malformed ADT node header at offset {off}", code="malformed_adt")
        props, children = struct.unpack_from("<II", adt_bytes, off)
        off += 8
        if props > (size - off) // 36:
            raise KitError(f"Malformed ADT property count {props} at offset {off}", code="malformed_adt")

        node_name = ""
        found_props: list[tuple[str, bytes]] = []
        for _ in range(props):
            if size - off < 36:
                raise KitError(f"Truncated ADT property at offset {off}", code="malformed_adt")
            raw_key = adt_bytes[off:off + 32]
            if b"\x00" not in raw_key:
                raise KitError(f"Unterminated ADT property name at offset {off}", code="malformed_adt")
            key = raw_key.split(b"\x00", 1)[0].decode("latin1")
            length = struct.unpack_from("<I", adt_bytes, off + 32)[0]
            off += 36
            if length > size - off:
                raise KitError(f"ADT property {key!r} overflows buffer", code="malformed_adt")
            val = adt_bytes[off:off + length]
            if key == "name":
                node_name = val.split(b"\x00", 1)[0].decode("latin1")
            else:
                found_props.append((key, val))
                if key == "nt01-scanout-backbuffer":
                    has_backbuffer = True
                elif key == "nt01-display-present-trace":
                    has_present_trace = True
            off = (off + length + 3) & ~3
            if off > size:
                raise KitError(f"Aligned ADT offset {off} exceeds size {size}", code="malformed_adt")

        if depth == 1 and node_name == "chosen":
            for key, val in found_props:
                if key == "darwinboot-memory-size":
                    if len(val) == 8:
                        xnu_window_bytes = struct.unpack_from("<Q", val, 0)[0]
                    elif len(val) == 4:
                        xnu_window_bytes = struct.unpack_from("<I", val, 0)[0]

        if depth == 2 and parent_name == "chosen" and node_name == "memory-map":
            for key, val in found_props:
                companion = ADT_COMPANIONS.get(key)
                if companion is not None:
                    if len(val) != 16:
                        raise KitError(
                            f"ADT /chosen/memory-map/{key} expected 16 bytes, got {len(val)}",
                            code="malformed_adt",
                        )
                    required_map[companion] = True

        if children > (size - off) // 8:
            raise KitError(f"Malformed ADT children count {children} at offset {off}", code="malformed_adt")
        for _ in range(children):
            off = walk(off, depth + 1, node_name if depth == 1 else "")
        return off

    end_off = walk(0, 0, "")
    if end_off != size:
        raise KitError(f"ADT trailing bytes: parsed {end_off} != {size}", code="malformed_adt")

    if xnu_window_bytes is None:
        raise KitError("ADT missing /chosen/darwinboot-memory-size", code="malformed_adt")

    return {
        "xnu_window_bytes": xnu_window_bytes,
        "xnu_window_mib": xnu_window_bytes // (1024 * 1024),
        "required_sidecars": sorted(k for k, needed in required_map.items() if needed),
        "required_all": ["kernel.macho", "kernel.macho.adt"] + sorted(k for k, needed in required_map.items() if needed),
        "has_backbuffer": has_backbuffer,
        "has_present_trace": has_present_trace,
    }
