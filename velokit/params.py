"""Structured XNU boot_args handling, unixnu.toml generation, and 3-way merge."""
from __future__ import annotations

import copy
from typing import Any

from . import KitError
from .bootargs_codec import MAX_EXPANDED_BOOT_ARGS_LEN, MAX_WIRE_BOOT_ARGS_LEN, encode_boot_args

MAX_BOOT_ARGS_LEN = MAX_WIRE_BOOT_ARGS_LEN  # DarwinBoot DARWIN_BOOT_ARGS.CommandLine[1024]


def _validate_token(text: str, role: str) -> None:
    if not text or any(c.isspace() for c in text) or any(c in text for c in ('"', "'", "\\", "\x00")):
        raise KitError(f"Invalid {role} token: {text!r}", code="invalid_boot_arg")


def parse_boot_args_str(args_str: str) -> dict[str, str | bool]:
    """Parse flat boot-args command line into ordered structured dict."""
    out: dict[str, str | bool] = {}
    for tok in args_str.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            _validate_token(k, "key")
            _validate_token(v, "value")
            out[k] = v
        else:
            _validate_token(tok, "flag")
            out[tok] = True
    return out


def validate_boot_args(
    args: dict[str, Any],
    *,
    allow_unsafe: bool = False,
    allow_compressed: bool = False,
) -> None:
    if not isinstance(args, dict):
        raise KitError("boot_args must be an object", code="invalid_boot_arg")
    for k, v in args.items():
        _validate_token(str(k), "key")
        if isinstance(v, bool):
            if not v:
                raise KitError(f"Boolean false not valid in boot_args dict for key {k!r}", code="invalid_boot_arg")
        else:
            _validate_token(str(v), "value")
    if not allow_unsafe and str(args.get("vc-text-scale", "")) == "3":
        raise KitError(
            "Blocked unsafe boot-arg vc-text-scale=3 (crashes at IOSurface init; use scale=2)",
            code="unsafe_boot_arg",
        )
    rendered = render_boot_args(args, validate=False)
    if not rendered:
        raise KitError("Rendered boot_args cannot be empty", code="invalid_boot_arg")
    if allow_compressed:
        if len(rendered) > MAX_EXPANDED_BOOT_ARGS_LEN:
            raise KitError(
                f"Rendered boot_args length {len(rendered)} exceeds max {MAX_EXPANDED_BOOT_ARGS_LEN}",
                code="boot_args_too_long",
            )
        encode_boot_args(rendered)
    elif len(rendered) > MAX_BOOT_ARGS_LEN:
        raise KitError(
            f"Rendered boot_args length {len(rendered)} exceeds max {MAX_BOOT_ARGS_LEN}",
            code="boot_args_too_long",
        )


def render_boot_args(
    args: dict[str, Any],
    *,
    validate: bool = True,
    allow_unsafe: bool = False,
    allow_compressed: bool = False,
) -> str:
    if validate:
        validate_boot_args(args, allow_unsafe=allow_unsafe, allow_compressed=allow_compressed)
    parts: list[str] = []
    for k, v in args.items():
        if isinstance(v, bool):
            if v:
                parts.append(str(k))
        else:
            parts.append(f"{k}={v}")
    return " ".join(parts)


def render_wire_boot_args(
    args: dict[str, Any],
    *,
    allow_unsafe: bool = False,
    compress: bool = False,
) -> tuple[str, str, bool]:
    """Return (plain_boot_args, wire_boot_args, is_compressed)."""
    plain = render_boot_args(args, allow_unsafe=allow_unsafe, allow_compressed=compress)
    if not compress:
        return plain, plain, False
    wire = encode_boot_args(plain)
    if len(plain) > MAX_BOOT_ARGS_LEN or len(wire) < len(plain):
        return plain, wire, True
    return plain, plain, False


def render_unixnu_toml(
    args: dict[str, Any],
    *,
    title: str = "qvanise host-only XNU 24A446",
    allow_unsafe: bool = False,
    compress: bool = False,
) -> str:
    _, cmd, _ = render_wire_boot_args(args, allow_unsafe=allow_unsafe, compress=compress)
    safe_title = title.replace('"', "'")
    return (
        "version = 1\n"
        "[boot]\n"
        "timeout = 1\n"
        'default = "xnu"\n'
        "[kits]\n"
        "autoload = false\n"
        "[[entry]]\n"
        'id = "xnu"\n'
        f'title = "{safe_title}"\n'
        'type = "xnu"\n'
        'path = "Payloads/kernel.macho"\n'
        f'args = "{cmd}"\n'
        "[[entry]]\n"
        'id = "reset"\n'
        'title = "Restart"\n'
        'type = "action"\n'
        'action = "reset"\n'
        "[[entry]]\n"
        'id = "shutdown"\n'
        'title = "Power off"\n'
        'type = "action"\n'
        'action = "shutdown"\n'
    )


def apply_override(
    base: dict[str, str | bool],
    override_doc: dict[str, Any] | None,
) -> tuple[dict[str, str | bool], dict[str, Any]]:
    """Apply [boot_args.set] and [boot_args.unset] onto base dict, returning (effective, diff)."""
    eff: dict[str, str | bool] = copy.deepcopy(base)
    if not override_doc:
        return eff, {"set": {}, "unset": []}

    ba_section = override_doc.get("boot_args", {})
    if not isinstance(ba_section, dict):
        raise KitError("[boot_args] in params.override.toml must be a table", code="invalid_override")

    raw_set = ba_section.get("set", {})
    raw_unset = ba_section.get("unset", [])
    if not isinstance(raw_set, dict):
        raise KitError("[boot_args.set] must be a TOML table", code="invalid_override")
    if isinstance(raw_unset, dict):
        # Accept empty [boot_args.unset] table or { key = true }
        unset_keys = [str(k) for k, v in raw_unset.items() if v]
    elif isinstance(raw_unset, list):
        unset_keys = [str(k) for k in raw_unset]
    else:
        raise KitError("[boot_args].unset must be a list", code="invalid_override")

    applied_set: dict[str, str | bool] = {}
    for k, v in raw_set.items():
        if isinstance(v, bool):
            if v:
                eff[k] = True
                applied_set[k] = True
            else:
                eff.pop(k, None)
        else:
            sval = str(v)
            _validate_token(k, "key")
            _validate_token(sval, "value")
            eff[k] = sval
            applied_set[k] = sval

    applied_unset: list[str] = []
    for key in unset_keys:
        if key in eff:
            eff.pop(key)
        applied_unset.append(key)

    return eff, {"set": applied_set, "unset": applied_unset}


def diff_boot_args(base: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    changed: dict[str, Any] = {}
    removed: list[str] = []
    for k, v in target.items():
        if k not in base or base[k] != v:
            changed[k] = {"from": base.get(k), "to": v}
    for k in base:
        if k not in target:
            removed.append(k)
    return {"changed_or_added": changed, "removed": removed}


def three_way_merge_boot_args(
    ancestor: dict[str, Any],
    current: dict[str, Any],
    incoming: dict[str, Any],
) -> tuple[dict[str, str | bool], list[dict[str, Any]]]:
    """Semantic 3-way dictionary merge of structured boot_args."""
    _MISSING = object()
    keys: list[str] = []
    for src in (current, incoming, ancestor):
        for k in src:
            if k not in keys:
                keys.append(k)

    merged: dict[str, str | bool] = {}
    conflicts: list[dict[str, Any]] = []

    for k in keys:
        a = ancestor.get(k, _MISSING)
        c = current.get(k, _MISSING)
        n = incoming.get(k, _MISSING)

        if c == n:
            val = c
        elif a == c:
            val = n
        elif a == n:
            val = c
        else:
            conflicts.append({
                "key": k,
                "ancestor": None if a is _MISSING else a,
                "current_main": None if c is _MISSING else c,
                "incoming_lane": None if n is _MISSING else n,
            })
            continue

        if val is not _MISSING:
            merged[k] = val  # type: ignore[assignment]

    return merged, conflicts
