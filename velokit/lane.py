"""Parallel isolated agent workspaces (`lanes/<lane-id>/`) and UEFI build helper."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from . import KitError, atomic_write_json, load_json, now_iso
from .store import VALID_LAYERS, format_ref, ingest_files, normalize_ref, verify_manifest

LANE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

OVERRIDE_TEMPLATE = """# Declarative boot_args delta for this isolated lane.
# Other parallel agents won't touch this file; nt01 promote merges it semantically.

[boot_args]
unset = []

[boot_args.set]
# Example: cpus = "8"
"""


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise KitError(
            f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}",
            code="git_error",
        )
    return proc.stdout.strip()


def load_baseline(kit_root: Path, baseline_id: str) -> dict[str, Any]:
    bpath = kit_root / "baselines" / f"{baseline_id}.json"
    if not bpath.is_file():
        raise KitError(f"Unknown baseline: {baseline_id!r}", code="unknown_baseline")
    return load_json(bpath)


def list_baselines(kit_root: Path) -> dict[str, Any]:
    current = load_json(kit_root / "baselines" / "CURRENT.json")
    items: list[dict[str, Any]] = []
    for p in sorted((kit_root / "baselines").glob("*.json")):
        if p.name == "CURRENT.json":
            continue
        doc = load_json(p)
        items.append({
            "baseline_id": doc["baseline_id"],
            "revision": doc["revision"],
            "is_default": doc["baseline_id"] == current.get("default_baseline"),
            "description": doc.get("description", ""),
            "layers": doc["layers"],
            "capabilities": doc["capabilities"],
            "verified_evidence": doc.get("verified_evidence", {}),
        })
    return {"default_baseline": current.get("default_baseline"), "baselines": items}


def start_lane(
    kit_root: Path,
    lane_id: str,
    *,
    baseline_id: str,
    owner: str = "agent",
    with_worktree: bool = False,
) -> dict[str, Any]:
    if not LANE_ID_RE.match(lane_id):
        raise KitError(f"Invalid lane_id {lane_id!r}", code="invalid_id")
    lane_dir = kit_root / "lanes" / lane_id
    if lane_dir.exists():
        raise KitError(f"Lane already exists: {lane_id}", code="already_exists")

    baseline = load_baseline(kit_root, baseline_id)
    head_commit = _git(kit_root, "rev-parse", "HEAD")

    lane_dir.mkdir(parents=True, exist_ok=False)
    override_path = lane_dir / "params.override.toml"
    override_path.write_text(OVERRIDE_TEMPLATE, encoding="utf-8")

    worktree_rel: str | None = None
    branch_name: str | None = None
    if with_worktree:
        branch_name = f"lane/{lane_id}"
        wt_path = lane_dir / "worktree"
        _git(kit_root, "worktree", "add", "-b", branch_name, str(wt_path), head_commit)
        worktree_rel = "worktree"

    lane_meta = {
        "schema_version": 1,
        "lane_id": lane_id,
        "owner": owner,
        "created_at": now_iso(),
        "base_baseline": baseline_id,
        "base_revision": baseline["revision"],
        "base_git_commit": head_commit,
        "base_layers": dict(baseline["layers"]),
        "base_boot_args": dict(baseline["boot_args"]),
        "layer_overrides": {},
        "worktree": worktree_rel,
        "git_branch": branch_name,
    }
    atomic_write_json(lane_dir / "lane.json", lane_meta)
    return lane_meta


def set_lane_layer(kit_root: Path, lane_id: str, layer: str, manifest_ref: str) -> dict[str, Any]:
    if layer not in VALID_LAYERS:
        raise KitError(f"Invalid layer: {layer}", code="invalid_layer")
    lane_dir = kit_root / "lanes" / lane_id
    lane = load_json(lane_dir / "lane.json")
    _, mid = normalize_ref(manifest_ref, layer)
    ref = format_ref(layer, mid)
    verify_manifest(kit_root, ref, layer)
    lane.setdefault("layer_overrides", {})[layer] = ref
    atomic_write_json(lane_dir / "lane.json", lane)
    return lane


def list_lanes(kit_root: Path) -> list[dict[str, Any]]:
    lanes_dir = kit_root / "lanes"
    if not lanes_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for d in sorted(lanes_dir.iterdir()):
        meta_path = d / "lane.json"
        if not meta_path.is_file():
            continue
        meta = load_json(meta_path)
        receipt_ok = (d / "out" / "build-receipt.json").is_file()
        ev_path = d / "evidence.json"
        verdict = load_json(ev_path).get("verdict") if ev_path.is_file() else None
        out.append({
            "lane_id": meta["lane_id"],
            "owner": meta.get("owner"),
            "base_baseline": meta["base_baseline"],
            "base_revision": meta["base_revision"],
            "layer_overrides": meta.get("layer_overrides", {}),
            "has_worktree": bool(meta.get("worktree")),
            "packed": receipt_ok,
            "hw_verdict": verdict,
        })
    return out


def clean_lane(kit_root: Path, lane_id: str) -> dict[str, Any]:
    lane_dir = kit_root / "lanes" / lane_id
    if not lane_dir.exists():
        raise KitError(f"Lane not found: {lane_id}", code="not_found")
    meta = load_json(lane_dir / "lane.json")
    if meta.get("worktree"):
        wt_path = lane_dir / meta["worktree"]
        if wt_path.exists():
            subprocess.run(["git", "-C", str(kit_root), "worktree", "remove", "--force", str(wt_path)], check=False, capture_output=True)
        branch = meta.get("git_branch")
        if branch:
            subprocess.run(["git", "-C", str(kit_root), "branch", "-D", branch], check=False, capture_output=True)
    shutil.rmtree(lane_dir)
    return {"cleaned": lane_id}


def build_firmware_in_lane(
    kit_root: Path,
    lane_id: str,
    *,
    manifest_id: str | None = None,
    uefi_reads_toml: bool = True,
    uefi_high_mem_dxe: bool = True,
    notes: str = "",
) -> dict[str, Any]:
    """Compile UEFI firmware from lane's worktree (or kit main src), run ASan test, ingest to store."""
    lane_dir = kit_root / "lanes" / lane_id
    lane = load_json(lane_dir / "lane.json")
    src_root = (lane_dir / "worktree" / "src") if lane.get("worktree") else (kit_root / "src")

    # Offline ASan/UBSan test of TOML boot-args parser if present
    toml_test = src_root / "board" / "scripts" / "test-bootargs-toml.c"
    if toml_test.is_file():
        test_bin = lane_dir / "build-uefi" / "test-bootargs-toml"
        test_bin.parent.mkdir(parents=True, exist_ok=True)
        c_proc = subprocess.run(
            [
                "clang-20", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                "-I", str(src_root / "board" / "firmware" / "mu" / "qvanisePkg"),
                str(toml_test), "-o", str(test_bin),
            ],
            capture_output=True, text=True,
        )
        if c_proc.returncode != 0:
            raise KitError(f"test-bootargs-toml compile failed:\n{c_proc.stderr}", code="asan_compile_failed")
        r_proc = subprocess.run([str(test_bin)], capture_output=True, text=True)
        if r_proc.returncode != 0:
            raise KitError(f"test-bootargs-toml runtime failed:\n{r_proc.stdout}\n{r_proc.stderr}", code="asan_test_failed")

    build_dir = lane_dir / "build-uefi"
    b_proc = subprocess.run(
        ["bash", str(src_root / "build-firmware.sh"), str(build_dir), str(kit_root)],
        capture_output=True, text=True,
    )
    if b_proc.returncode != 0:
        raise KitError(
            f"UEFI firmware build failed:\n{b_proc.stderr}\nSee {build_dir / 'firmware.log'} and {build_dir / 'loader.log'}",
            code="fw_build_failed",
        )

    rel = build_dir / "release"
    commit = _git(lane_dir / "worktree" if lane.get("worktree") else kit_root, "rev-parse", "--short", "HEAD")
    mid = manifest_id or f"{lane_id}-{commit}"

    files = {
        "SILICIUM_UEFI.fd": rel / "SILICIUM_UEFI.fd",
        "DarwinBoot.efi": rel / "DarwinBoot.efi",
        "FVMAIN_COMPACT.Fv.map": rel / "FVMAIN_COMPACT.Fv.map",
        "Nt01ProbeBds.efi": rel / "Nt01ProbeBds.efi",
        "baseline-inputs.json": rel / "baseline-inputs.json",
    }
    manifest = ingest_files(
        kit_root,
        "firmware",
        mid,
        files,
        capabilities={
            "uefi_reads_unixnu_toml": uefi_reads_toml,
            "uefi_high_mem_dxe": uefi_high_mem_dxe,
        },
        source_commit=commit,
        builder=f"ubuntu-clang20:{lane_id}",
        notes=notes,
    )
    # Remove intermediate EDK2 Build artifacts to keep workspace lean
    shutil.rmtree(build_dir / "uefi" / "Build", ignore_errors=True)
    set_lane_layer(kit_root, lane_id, "firmware", manifest["ref"])
    return manifest
