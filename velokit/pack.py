"""Contract validation and stateless 4-layer image assembly (`nt01 pack`)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path
from typing import Any

from . import KitError, atomic_write_json, load_json, now_iso, sha256_bytes, sha256_file
from .adt import inspect_adt_bytes
from .params import (
    MAX_BOOT_ARGS_LEN,
    apply_override,
    diff_boot_args,
    render_boot_args,
    render_unixnu_toml,
    render_wire_boot_args,
    validate_boot_args,
)
from .store import format_ref, materialize_blobs, normalize_ref, verify_manifest

EXPECTED_WDT_BARK_MS = 30000
EXPECTED_WDT_BITE_MS = 45000


def _src_root(kit_root: Path, lane_dir: Path | None) -> Path:
    """Use lane worktree/src if present, else kit_root/src."""
    if lane_dir is not None:
        wt_src = lane_dir / "worktree" / "src"
        if wt_src.is_dir():
            return wt_src
    return kit_root / "src"


def _read_override_toml(override_path: Path) -> dict[str, Any]:
    if not override_path.is_file():
        return {}
    try:
        return tomllib.loads(override_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise KitError(f"Invalid TOML in {override_path}: {exc}", code="invalid_override") from exc


def resolve_effective_spec(
    kit_root: Path,
    baseline: dict[str, Any],
    *,
    layer_overrides: dict[str, str] | None = None,
    override_doc: dict[str, Any] | None = None,
    allow_unsafe_args: bool = False,
) -> dict[str, Any]:
    """Resolve effective 4 layers, verify all contracts (Gate 1 preflight), and return spec."""
    eff_layers: dict[str, str] = {}
    for layer in ("firmware", "kernel", "adt"):
        raw_ref = (layer_overrides or {}).get(layer) or baseline["layers"][layer]
        l_name, mid = normalize_ref(raw_ref, layer)
        eff_layers[layer] = format_ref(l_name, mid)

    fw_manifest = verify_manifest(kit_root, eff_layers["firmware"], "firmware")
    kn_manifest = verify_manifest(kit_root, eff_layers["kernel"], "kernel")
    adt_manifest = verify_manifest(kit_root, eff_layers["adt"], "adt")

    fw_caps = fw_manifest.get("capabilities", {})
    kn_caps = kn_manifest.get("capabilities", {})
    adt_caps = adt_manifest.get("capabilities", {})

    kn_zba = bool(kn_caps.get("boot_args_compressed", False))

    base_args = dict(baseline.get("boot_args", {}))
    eff_args, override_diff = apply_override(base_args, override_doc)
    plain_len = len(render_boot_args(eff_args, validate=False))
    if not kn_zba and plain_len > MAX_BOOT_ARGS_LEN:
        validate_boot_args(eff_args, allow_unsafe=allow_unsafe_args, allow_compressed=True)
        raise KitError(
            f"Contract violation: rendered boot_args length is {plain_len} bytes (> {MAX_BOOT_ARGS_LEN}), "
            f"but kernel {eff_layers['kernel']} lacks boot_args_compressed=true",
            code="contract_violation",
        )
    rendered_args, wire_args, is_compressed = render_wire_boot_args(
        eff_args, allow_unsafe=allow_unsafe_args, compress=kn_zba,
    )
    toml_text = render_unixnu_toml(
        eff_args,
        title=f"qvanise {baseline['baseline_id']} rev{baseline.get('revision', 0)}",
        allow_unsafe=allow_unsafe_args,
        compress=kn_zba,
    )

    has_param_override = bool(override_diff["set"] or override_diff["unset"])

    # --- Gate 1 Compatibility Contract Checks ---
    xnu_window_mib = int(adt_caps.get("xnu_window_mib", 336))
    if xnu_window_mib > 336 and not fw_caps.get("uefi_high_mem_dxe", False):
        raise KitError(
            f"Contract violation: ADT window is {xnu_window_mib} MiB (>336 MiB), "
            f"but firmware {eff_layers['firmware']} lacks uefi_high_mem_dxe=true",
            code="contract_violation",
        )
    if has_param_override and not fw_caps.get("uefi_reads_unixnu_toml", False):
        raise KitError(
            f"Contract violation: lane has params.override.toml changes, "
            f"but firmware {eff_layers['firmware']} does not read unixnu.toml",
            code="contract_violation",
        )

    # Check required sidecars declared by ADT exist in kernel manifest
    kn_files = set(kn_manifest.get("blobs", {}).keys())
    if "kernel.macho" not in kn_files:
        raise KitError(f"Kernel manifest {eff_layers['kernel']} missing kernel.macho", code="contract_violation")
    req_sidecars = adt_caps.get("required_sidecars", [])
    missing_sidecars = [s for s in req_sidecars if s not in kn_files]
    if missing_sidecars:
        raise KitError(
            f"ADT {eff_layers['adt']} requires sidecars missing from kernel {eff_layers['kernel']}: "
            + ", ".join(missing_sidecars),
            code="contract_violation",
        )

    combined_caps = {
        "uefi_reads_unixnu_toml": bool(fw_caps.get("uefi_reads_unixnu_toml", False)),
        "uefi_high_mem_dxe": bool(fw_caps.get("uefi_high_mem_dxe", False)),
        "xnu_console_on_screen": bool(kn_caps.get("xnu_console_on_screen", False)),
        "gmu_oas_bits": int(kn_caps.get("gmu_oas_bits", 32)),
        "boot_args_compressed": kn_zba,
        "xnu_window_mib": xnu_window_mib,
        "wdt_bark_ms": EXPECTED_WDT_BARK_MS,
        "wdt_bite_ms": EXPECTED_WDT_BITE_MS,
    }

    return {
        "layers": eff_layers,
        "manifests": {"firmware": fw_manifest, "kernel": kn_manifest, "adt": adt_manifest},
        "capabilities": combined_caps,
        "boot_args": eff_args,
        "rendered_boot_args": rendered_args,
        "wire_boot_args": wire_args,
        "boot_args_compressed": is_compressed,
        "toml_text": toml_text,
        "params_diff": diff_boot_args(base_args, eff_args),
    }


def _run_checked(cmd: list[str], *, env: dict[str, str] | None = None, cwd: Path | None = None, log_file: Path | None = None) -> str:
    child_env = dict(os.environ if env is None else env, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(cmd, env=child_env, cwd=str(cwd) if cwd else None, capture_output=True, text=True)
    if log_file is not None:
        log_file.write_text((proc.stdout or "") + (proc.stderr or ""), encoding="utf-8")
    if proc.returncode != 0:
        raise KitError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{(proc.stderr or proc.stdout).strip()}",
            code="command_failed",
        )
    return proc.stdout


def pack_resolved(
    kit_root: Path,
    src_root: Path,
    resolved: dict[str, Any],
    out_dir: Path,
    *,
    tag_override: str | None = None,
    lane_id: str | None = None,
    baseline_id: str = "",
    baseline_rev: int = 0,
) -> dict[str, Any]:
    """Build payload.img + nt01-mu-guard.host-only.img into out_dir with full Gate 1 verification."""
    out_dir.mkdir(parents=True, exist_ok=True)
    vendor = kit_root / "vendor"
    capture_dir = (vendor / "capture-nt01-1.0.31").resolve()
    unixnu_scripts = (vendor / "unixnu-core" / "scripts").resolve()

    make_fat = src_root / "board" / "scripts" / "make-payload-fat.py"
    check_disp = src_root / "kernel" / "check-display.py"
    unique_tag_py = src_root / "unique-tag.py"
    build_mu_entry = src_root / "board" / "scripts" / "build-mu-entry.py"
    verify_split = src_root / "verify-guard-split.py"
    layout_toml = src_root / "layout.toml"

    manifests = resolved["manifests"]
    payload_img = out_dir / "payload.img"
    wrapped_dir = out_dir / "wrapped"
    if wrapped_dir.exists():
        shutil.rmtree(wrapped_dir)

    with tempfile.TemporaryDirectory(prefix="nt01-pack-") as tmp_s:
        tmp = Path(tmp_s)
        stage_payload = tmp / "payloads"
        stage_fw = tmp / "firmware"

        kn_paths = materialize_blobs(kit_root, manifests["kernel"], stage_payload)
        adt_paths = materialize_blobs(kit_root, manifests["adt"], stage_payload)
        fw_paths = materialize_blobs(kit_root, manifests["firmware"], stage_fw)

        # Double-check binary ADT vs materialized files before mkfs.fat
        adt_info = inspect_adt_bytes(adt_paths["kernel.macho.adt"].read_bytes())
        expected_set = set(adt_info["required_all"])
        for extra in set(kn_paths.keys()) - expected_set:
            if extra != "kernel.macho":
                (stage_payload / extra).unlink(missing_ok=True)

        toml_path = tmp / "unixnu.toml"
        toml_path.write_text(resolved["toml_text"], encoding="utf-8")

        _run_checked([
            "python3", str(make_fat),
            "--payload-dir", str(stage_payload),
            "--toml", str(toml_path),
            "--out", str(payload_img),
            "--force",
        ])
        _run_checked(["python3", str(check_disp), str(payload_img)])

        fat_bytes = payload_img.stat().st_size
        fat_sha = sha256_file(payload_img)

        # Populate first-entry-inputs.json for build-mu-entry.py contract
        baseline_inputs = fw_paths.get("baseline-inputs.json")
        if baseline_inputs and baseline_inputs.is_file():
            inputs_doc = json.loads(baseline_inputs.read_text(encoding="utf-8"))
        else:
            inputs_doc = {"payload": {"fat_base": 3241934848, "fat_bytes": fat_bytes, "fat_rva": 39395328, "fat_sha256": ""}}
        if inputs_doc["payload"]["fat_bytes"] != fat_bytes:
            raise KitError(
                f"FAT bytes mismatch: expected {inputs_doc['payload']['fat_bytes']}, got {fat_bytes}",
                code="contract_violation",
            )
        inputs_doc["payload"]["fat_sha256"] = fat_sha
        if "DarwinBoot.efi" in fw_paths:
            inputs_doc["darwinboot_sha256"] = sha256_file(fw_paths["DarwinBoot.efi"])
        atomic_write_json(stage_fw / "first-entry-inputs.json", inputs_doc)

        if tag_override:
            tag = tag_override
        else:
            tag = _run_checked(["python3", str(unique_tag_py)]).strip()
        (out_dir / "run-tag.txt").write_text(tag + "\n", encoding="utf-8")

        wrap_env = os.environ.copy()
        wrap_env["PYTHONPATH"] = str(unixnu_scripts)
        wrap_env["NT01_ALLOW_CAPTURED_RAM"] = "1"
        wrap_env["NT01_CAPTURE_DIR"] = str(capture_dir)

        _run_checked(
            [
                "python3", str(build_mu_entry),
                str(capture_dir / "boot-a-fastboot-control.img"),
                str(fw_paths["SILICIUM_UEFI.fd"]),
                str(capture_dir),
                str(capture_dir / "handoff-telemetry"),
                str(layout_toml),
                str(wrapped_dir),
                "--ram-fat", str(payload_img),
                "--guard-define", "NT01_GUARD_CHECKPOINT=1",
                "--guard-define", "CHECKPOINT_BASE=0xd7f80000",
                "--guard-define", f"NT01_RUN_TAG={tag}",
                "--guard-define", "SPLASH_BYTES=0",
                "--guard-define", "SPLASH_BARS=0",
                "--guard-define", "NT01_GUARD_SKIP_VALIDATION=1",
            ],
            env=wrap_env,
            log_file=out_dir / "wrap.log",
        )

        img_path = wrapped_dir / "nt01-mu-guard.host-only.img"
        _run_checked(
            ["python3", str(verify_split), str(img_path)],
            env=wrap_env,
            log_file=out_dir / "guard-doorbell-tests.log",
        )

    # Mandatory Guard manifest safety audit (WDT 30s/45s & FD integrity)
    guard_manifest = load_json(wrapped_dir / "guard-manifest.json")
    consts = guard_manifest.get("constants", {})
    if consts.get("WDT_BARK_MS") != EXPECTED_WDT_BARK_MS or consts.get("WDT_BITE_MS") != EXPECTED_WDT_BITE_MS:
        raise KitError(
            f"Safety violation: unexpected WDT constants {consts.get('WDT_BARK_MS')}/{consts.get('WDT_BITE_MS')}",
            code="wdt_violation",
        )
    fd_sha = manifests["firmware"]["blobs"]["SILICIUM_UEFI.fd"]["sha256"]
    if guard_manifest.get("fd_sha256") != fd_sha:
        raise KitError("Wrapped FD SHA256 mismatch vs firmware manifest", code="wrap_mismatch")

    receipt = {
        "schema_version": 1,
        "packed_at": now_iso(),
        "lane_id": lane_id,
        "baseline_id": baseline_id,
        "baseline_revision": baseline_rev,
        "run_tag": tag,
        "layers": resolved["layers"],
        "capabilities": resolved["capabilities"],
        "boot_args": resolved["boot_args"],
        "rendered_boot_args": resolved["rendered_boot_args"],
        "rendered_boot_args_bytes": len(resolved["rendered_boot_args"]),
        "wire_boot_args": resolved["wire_boot_args"],
        "wire_boot_args_bytes": len(resolved["wire_boot_args"]),
        "boot_args_compressed": resolved["boot_args_compressed"],
        "params_diff": resolved["params_diff"],
        "payload_img": str(payload_img),
        "payload_sha256": fat_sha,
        "image_path": str(img_path),
        "image_sha256": guard_manifest["artifact_sha256"],
        "image_bytes": guard_manifest["artifact_bytes"],
        "guard_constants": {
            "WDT_BARK_MS": consts["WDT_BARK_MS"],
            "WDT_BITE_MS": consts["WDT_BITE_MS"],
            "NT01_RUN_TAG": consts["NT01_RUN_TAG"],
        },
        "gate1_ok": True,
    }
    atomic_write_json(out_dir / "build-receipt.json", receipt)
    return receipt


def pack_lane(
    kit_root: Path,
    lane_id: str,
    *,
    tag_override: str | None = None,
    allow_unsafe_args: bool = False,
) -> dict[str, Any]:
    lane_dir = kit_root / "lanes" / lane_id
    lane = load_json(lane_dir / "lane.json")
    input_root = kit_root
    source = _src_root(kit_root, lane_dir)
    pinned = lane.get("pack_inputs_sha256")
    if pinned:
        input_root = lane_dir / "inputs"
        lock_path = input_root / "lock.json"
        if input_root.is_symlink() or lock_path.is_symlink() or not lock_path.is_file() or sha256_file(lock_path) != pinned:
            raise KitError("Lane input lock mismatch", code="snapshot_mismatch")
        files = load_json(lock_path)["files"]
        actual = {}
        for path in input_root.rglob("*"):
            if path.is_symlink():
                raise KitError(f"Symlink in frozen inputs: {path}", code="snapshot_mismatch")
            if path.is_file() and path != lock_path:
                actual[str(path.relative_to(input_root))] = sha256_file(path)
        if actual != files:
            raise KitError("Frozen lane input contents changed", code="snapshot_mismatch")
        source = input_root / "src"
    baseline = load_json(input_root / "baselines" / f"{lane['base_baseline']}.json")
    if baseline["revision"] != lane["base_revision"]:
        archived = kit_root / "archive" / "baselines" / f"{lane['base_baseline']}-rev{lane['base_revision']}.json"
        baseline = load_json(archived)
        if baseline["layers"] != lane["base_layers"] or baseline["boot_args"] != lane["base_boot_args"]:
            raise KitError("Archived baseline does not match the lane", code="baseline_mismatch")
    source_tree = None
    if lane.get("worktree"):
        work = lane_dir / lane["worktree"]
        if subprocess.check_output(["git", "-C", str(work), "status", "--porcelain"], text=True).strip():
            raise KitError("Commit worktree changes before packing", code="dirty_worktree")
        source_tree = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD^{tree}"], text=True).strip()
    override_path = lane_dir / "params.override.toml"
    override_doc = _read_override_toml(override_path)

    resolved = resolve_effective_spec(
        input_root,
        baseline,
        layer_overrides=lane.get("layer_overrides", {}),
        override_doc=override_doc,
        allow_unsafe_args=allow_unsafe_args,
    )
    receipt = pack_resolved(
        input_root,
        source,
        resolved,
        lane_dir / "out",
        tag_override=tag_override,
        lane_id=lane_id,
        baseline_id=baseline["baseline_id"],
        baseline_rev=baseline["revision"],
    )
    # Stamp input hashes into receipt so promote() detects un-packed post-pack edits
    if source_tree:
        receipt["source_tree"] = source_tree
    receipt["lane_json_sha256"] = sha256_file(lane_dir / "lane.json")
    receipt["override_toml_sha256"] = sha256_file(override_path) if override_path.is_file() else sha256_bytes(b"")
    atomic_write_json(lane_dir / "out" / "build-receipt.json", receipt)
    return receipt
