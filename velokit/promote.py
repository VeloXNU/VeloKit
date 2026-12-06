"""Autonomous serialized mainline merge queue (`nt01 promote` and `nt01 rollback`)."""
from __future__ import annotations

import contextlib
import fcntl
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path
from typing import Any, Iterator

from . import KitError, atomic_write_json, load_json, now_iso, sha256_bytes, sha256_file
from .pack import _src_root, pack_resolved, resolve_effective_spec
from .params import apply_override, render_boot_args, three_way_merge_boot_args
from .store import format_ref, normalize_ref


XNU_REMOTE = os.environ.get("VELOKIT_XNU_REMOTE", "")


@contextlib.contextmanager
def _promote_lock(kit_root: Path) -> Iterator[None]:
    lock_path = kit_root / ".nt01-promote.lock"
    with lock_path.open("a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise KitError(
            f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}",
            code="git_error",
        )
    return proc.stdout.strip()


def _worktree_is_dirty(path: Path) -> bool:
    return bool(_git(path, "status", "--porcelain"))


def _require_main_ancestor(repo: Path, commit: str, main: str, repo_name: str) -> None:
    result = subprocess.run(
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", commit, main],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise KitError(f"Source commit {commit} must be in {repo_name} main before promotion",
                       code="source_not_on_main", details={"repository": repo_name, "commit": commit})


def _verify_release_sources(
    kit_root: Path, current_layers: dict[str, str], merged_layers: dict[str, str],
    manifests: dict[str, Any], ios_main: str,
) -> None:
    # Older published manifests may lack provenance. Require it for all incoming layers.
    for layer, ref in merged_layers.items():
        if current_layers.get(layer) == ref:
            continue
        manifest = manifests[layer]
        ios_commit = manifest.get("source_commit", "")
        if not isinstance(ios_commit, str) or not re.fullmatch(r"[0-9a-f]{7,40}", ios_commit):
            raise KitError(f"{ref} needs an nt01-ios source commit", code="missing_release_source")
        _require_main_ancestor(kit_root, ios_commit, ios_main, "nt01-ios")
        if layer != "kernel":
            continue
        xnu_commit = manifest.get("xnu_commit", "")
        if not isinstance(xnu_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", xnu_commit):
            raise KitError(f"{ref} needs an nt01-xnu source commit; ingest it with --xnu-commit",
                           code="missing_release_source")
        # Fetch the published branch into an isolated repo so stale refs and local-only
        # branches cannot serve as evidence that the XNU source is available to others.
        if not XNU_REMOTE:
            raise KitError("VELOKIT_XNU_REMOTE is not configured", code="xnu_main_unavailable")
        with tempfile.TemporaryDirectory(prefix="nt01-xnu-main-") as temp:
            repo = Path(temp)
            _git(repo, "init", "--bare", "-q")
            try:
                result = subprocess.run(
                    ["git", "-C", str(repo), "fetch", "--quiet", "--no-tags", XNU_REMOTE,
                     "refs/heads/main:refs/heads/main"],
                    capture_output=True, text=True, timeout=60,
                    env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                )
            except subprocess.TimeoutExpired as exc:
                raise KitError("Timed out fetching nt01-xnu main", code="xnu_main_unavailable") from exc
            if result.returncode:
                raise KitError("Cannot verify the published nt01-xnu main branch", code="xnu_main_unavailable",
                               details={"stderr": result.stderr.strip()})
            _require_main_ancestor(repo, xnu_commit, "refs/heads/main", "nt01-xnu")


def _three_way_merge_layers(
    ancestor: dict[str, str],
    current: dict[str, str],
    lane_base: dict[str, str],
    lane_overrides: dict[str, str],
) -> tuple[dict[str, str], list[dict[str, Any]]]:
    merged: dict[str, str] = {}
    conflicts: list[dict[str, Any]] = []
    for layer in ("firmware", "kernel", "adt"):
        anc = ancestor[layer]
        cur = current[layer]
        inc = lane_overrides.get(layer, anc)
        if layer not in lane_overrides:
            merged[layer] = cur
        elif cur == anc or cur == inc:
            merged[layer] = inc
        else:
            conflicts.append({
                "layer": layer,
                "ancestor": anc,
                "current_main": cur,
                "incoming_lane": inc,
            })
    return merged, conflicts


def _append_audit_log(kit_root: Path, entry: dict[str, Any]) -> None:
    log_path = kit_root / "archive" / "promotions.jsonl"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        fh.flush()


def _verify_plugbench_hardware_evidence(
    kit_root: Path,
    run_tag: str,
    required_markers: list[str],
) -> dict[str, Any]:
    """Independently re-parse raw plugbench dump.bin and phase.log (zero trust on lane files)."""
    pb_root = Path(os.environ["VELOKIT_BENCH_DIR"]).resolve() if os.environ.get("VELOKIT_BENCH_DIR") else (kit_root / "vendor" / "velobench").resolve() if (kit_root / "vendor" / "velobench").exists() else (kit_root / "vendor" / "plugbench").resolve()
    tag_dir = pb_root / "artifacts" / "qvanise" / run_tag
    dump_bin = tag_dir / "dump.bin"
    phase_log = tag_dir / "phase.log"
    parser_py = pb_root / "devices" / "qvanise" / "parser.py"

    if not dump_bin.is_file() or not phase_log.is_file():
        raise KitError(
            f"Gate 2 failed: raw plugbench dump/phase.log missing for {run_tag} under {tag_dir}; run 'nt01 run' first",
            code="gate2_missing",
        )
    raw = dump_bin.read_bytes()
    if len(raw) != 0x200000:
        raise KitError(f"Gate 2 failed: {dump_bin} size {len(raw)} != 2 MiB", code="gate2_failed")

    spec = importlib.util.spec_from_file_location("_nt01_pb_qvanise_parser", parser_py)
    if spec is None or spec.loader is None:
        raise KitError(f"Cannot load plugbench parser from {parser_py}", code="internal_error")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parsed = mod.parse_bytes(raw, run_tag=run_tag)

    if str(parsed.get("run_tag", "")).lower() != run_tag.lower():
        raise KitError(
            f"Gate 2 failed: dump run_tag {parsed.get('run_tag')!r} != expected {run_tag!r}",
            code="gate2_tag_mismatch",
        )
    if parsed.get("panic"):
        raise KitError(f"Gate 2 failed: panic recorded in raw dump for {run_tag}", code="gate2_failed")

    markers_map = dict(parsed.get("markers", {}))
    usb_log_info: dict[str, Any] = {}
    usb_log_path = tag_dir / "usb-kernel.log"
    if "A.usb_log_captured" in required_markers or usb_log_path.is_file():
        if not usb_log_path.is_file():
            raise KitError(
                f"Gate 2 failed: USB kernel log missing for {run_tag}: {usb_log_path}",
                code="gate2_usb_log_missing",
            )
        usb_raw = usb_log_path.read_bytes()
        usb_text = usb_raw.decode("utf-8", "replace")
        has_printable_line = any(line.strip() and any(ch.isprintable() for ch in line)
                                 for line in usb_text.splitlines())
        if len(usb_raw) == 0 or not has_printable_line or ("\n" not in usb_text):
            if "A.usb_log_captured" in required_markers:
                raise KitError(
                    f"Gate 2 failed: USB kernel log {usb_log_path} is empty or invalid ({len(usb_raw)} bytes)",
                    code="gate2_usb_log_empty",
                )
        else:
            usb_log_info = {
                "usb_log_bytes": len(usb_raw),
                "usb_log_banner_seen": "QCOM XNU USB CDC ACM v1" in usb_text,
                "usb_log_sha256": sha256_bytes(usb_raw),
                "usb_log_path": str(usb_log_path),
            }
            markers_map["A.usb_log_captured"] = usb_log_info

    missing = [m for m in required_markers if not markers_map.get(m)]
    if missing:
        raise KitError(
            f"Gate 2 failed: baseline markers missing/regressed in raw dump ({', '.join(missing)})",
            code="gate2_regression",
        )

    phase_doc = load_json(phase_log)
    recovered = any(
        ev.get("result") == "recovered" and ev.get("state") == "android"
        for ev in phase_doc.get("recovery_events", [])
    )
    if not recovered:
        raise KitError(
            f"Gate 2 failed: device did not cleanly recover to Android in {phase_log}",
            code="gate2_recovery_failed",
        )

    actual_present = sorted(k for k, v in markers_map.items() if v)
    return {
        "run_tag": run_tag,
        "verdict": "PASS",
        "actual_present": actual_present,
        "dump_sha256": sha256_bytes(raw),
        "plugbench_evidence_path": str(tag_dir / "evidence.json"),
        **usb_log_info,
    }


def promote_lane(
    kit_root: Path,
    lane_id: str,
    *,
    skip_hw_check: bool = False,
    force_layer: bool = False,
    integration_evidence_path: Path | None = None,
    integration_tag: str | None = None,
) -> dict[str, Any]:
    """Autonomously validate Gates 1-3, rebase code, 3-way merge params/layers, and promote baseline."""
    if skip_hw_check and (os.environ.get("VELOKIT_INTERNAL_TEST_MODE") or os.environ.get("NT01_INTERNAL_TEST_MODE")) != "1":
        raise KitError("--skip-hw-check is disabled outside internal tests", code="forbidden")

    lane_dir = kit_root / "lanes" / lane_id
    if not (lane_dir / "lane.json").is_file():
        raise KitError(f"Lane not found: {lane_id}", code="not_found")

    with _promote_lock(kit_root), contextlib.ExitStack() as cleanup:
        lane = load_json(lane_dir / "lane.json")
        baseline_id = lane["base_baseline"]
        baseline_path = kit_root / "baselines" / f"{baseline_id}.json"
        current_baseline = load_json(baseline_path)

        # --- Gate 1 check: packed receipt exists & matches current lane inputs ---
        receipt_path = lane_dir / "out" / "build-receipt.json"
        if not receipt_path.is_file():
            raise KitError(f"Gate 1 failed: missing {receipt_path}; run 'nt01 pack' first", code="gate1_missing")
        receipt = load_json(receipt_path)
        if not receipt.get("gate1_ok"):
            raise KitError("Gate 1 failed: build-receipt gate1_ok is false", code="gate1_failed")

        override_path = lane_dir / "params.override.toml"
        cur_lane_sha = sha256_file(lane_dir / "lane.json")
        cur_ovr_sha = sha256_file(override_path) if override_path.is_file() else sha256_bytes(b"")
        if receipt.get("lane_json_sha256") != cur_lane_sha or receipt.get("override_toml_sha256") != cur_ovr_sha:
            raise KitError(
                "Lane config or params.override.toml changed after last pack; re-run 'nt01 pack' & 'nt01 run'",
                code="stale_pack",
            )

        # --- Gate 2 check: directly verify raw plugbench dump.bin & phase.log ---
        base_markers = list(current_baseline.get("verified_evidence", {}).get("markers", []))
        verified_hw: dict[str, Any] = {}
        if not skip_hw_check:
            verified_hw = _verify_plugbench_hardware_evidence(kit_root, receipt["run_tag"], base_markers)

        # --- Ensure main repo is on branch 'main' and clean before merging ---
        active_branch = _git(kit_root, "rev-parse", "--abbrev-ref", "HEAD")
        if active_branch != "main":
            raise KitError(f"Kit root must be on 'main' branch, found {active_branch!r}", code="wrong_branch")
        if _worktree_is_dirty(kit_root):
            raise KitError("Kit root main working tree has uncommitted changes", code="dirty_main")

        # --- 1. Code merge (if lane has worktree commits ahead of base_git_commit) ---
        code_merged = False
        rebased_commit = None
        if lane.get("worktree"):
            wt_dir = lane_dir / lane["worktree"]
            if _worktree_is_dirty(wt_dir):
                raise KitError(f"Worktree {wt_dir} has uncommitted changes; commit or discard first", code="dirty_worktree")
            wt_head = _git(wt_dir, "rev-parse", "HEAD")
            tested_tree = receipt.get("source_tree")
            if tested_tree and _git(wt_dir, "rev-parse", "HEAD^{tree}") != tested_tree:
                raise KitError("Lane source changed after packing; repeat pack and run", code="stale_pack")
            if not tested_tree and wt_head != lane["base_git_commit"] and not skip_hw_check:
                raise KitError("Legacy receipt does not bind modified sources; repeat pack and run", code="stale_pack")
            if wt_head != lane["base_git_commit"]:
                # Keep the tested lane commit untouched, including while waiting for integration evidence.
                tmp = cleanup.enter_context(tempfile.TemporaryDirectory(prefix="nt01-integrate-"))
                wt_dir = Path(tmp) / "worktree"
                _git(kit_root, "worktree", "add", "--detach", str(wt_dir), wt_head)
                cleanup.callback(_git, kit_root, "worktree", "remove", "--force", str(wt_dir))
                proc = subprocess.run(
                    ["git", "-C", str(wt_dir), "rebase", "main"],
                    capture_output=True, text=True,
                )
                if proc.returncode != 0:
                    conflicts = subprocess.run(
                        ["git", "-C", str(wt_dir), "diff", "--name-only", "--diff-filter=U"],
                        capture_output=True, text=True,
                    ).stdout.splitlines()
                    subprocess.run(["git", "-C", str(wt_dir), "rebase", "--abort"], capture_output=True)
                    raise KitError(
                        "Code rebase onto main conflicted; resolve in lane worktree and re-run pack/run",
                        code="code_conflict",
                        details={"conflicting_files": conflicts, "stderr": proc.stderr.strip()},
                    )
                rebased_commit = _git(wt_dir, "rev-parse", "HEAD")
                code_merged = True

        # --- 2. Semantic 3-way merge of boot_args ---
        override_doc = tomllib.loads(override_path.read_text(encoding="utf-8")) if override_path.is_file() else {}
        lane_eff_args, _ = apply_override(lane["base_boot_args"], override_doc)
        merged_args, arg_conflicts = three_way_merge_boot_args(
            lane["base_boot_args"],
            current_baseline["boot_args"],
            lane_eff_args,
        )
        if arg_conflicts:
            raise KitError(
                "3-way boot_args merge conflict on keys changed by both main and this lane",
                code="param_conflict",
                details={"conflicts": arg_conflicts},
            )
        # Validate syntax & safety of merged args (kernel contract checked by resolve_effective_spec)
        render_boot_args(merged_args, allow_compressed=True)

        # --- 3. 3-way merge of binary layers (firmware / kernel / adt) ---
        merged_layers, layer_conflicts = _three_way_merge_layers(
            lane["base_layers"],
            current_baseline["layers"],
            lane["base_layers"],
            lane.get("layer_overrides", {}),
        )
        if layer_conflicts and not force_layer:
            raise KitError(
                "Layer override conflict: main advanced the same layer after lane start (pass --force-layer to overwrite)",
                code="layer_conflict",
                details={"conflicts": layer_conflicts},
            )
        if layer_conflicts and force_layer:
            for c in layer_conflicts:
                merged_layers[c["layer"]] = c["incoming_lane"]

        # --- 4. Contract check on merged candidate & Gate 3 stale-base check ---
        stale_base = current_baseline["revision"] > lane["base_revision"]
        merged_preview_baseline = dict(current_baseline)
        merged_preview_baseline["layers"] = merged_layers
        merged_preview_baseline["boot_args"] = merged_args

        src_for_repack = (wt_dir / "src") if code_merged else _src_root(kit_root, None)
        resolved_merged = resolve_effective_spec(kit_root, merged_preview_baseline)
        _verify_release_sources(kit_root, current_baseline["layers"], merged_layers,
                                resolved_merged["manifests"], rebased_commit or "refs/heads/main")

        resolved_int_hw: dict[str, Any] = {}
        if stale_base:
            # Verify combined state packs cleanly (Gate 1 on merged result)
            repack_dir = lane_dir / "out-integration"
            int_receipt = pack_resolved(
                kit_root,
                src_for_repack,
                resolved_merged,
                repack_dir,
                lane_id=lane_id,
                baseline_id=baseline_id,
                baseline_rev=current_baseline["revision"],
            )
            if not skip_hw_check:
                int_tag = integration_tag
                if int_tag is None and integration_evidence_path is not None and integration_evidence_path.is_file():
                    int_tag = load_json(integration_evidence_path).get("run_tag")
                if not int_tag:
                    raise KitError(
                        f"Mainline advanced from rev{lane['base_revision']} to rev{current_baseline['revision']}; "
                        f"re-packed merged image at {int_receipt['image_path']} — "
                        "re-run on updated mainline and pass --integration-tag <0x...> before promoting",
                        code="integration_retest_required",
                        details={"merged_image": int_receipt["image_path"], "main_rev": current_baseline["revision"]},
                    )
                resolved_int_hw = _verify_plugbench_hardware_evidence(kit_root, int_tag, base_markers)

        # All checks passed: fast-forward main if lane had rebased code commits
        if code_merged and rebased_commit:
            _git(kit_root, "merge", "--ff-only", rebased_commit)

        # Archive old baseline revision before atomic update
        old_rev = int(current_baseline["revision"])
        new_rev = old_rev + 1
        snap_path = kit_root / "archive" / "baselines" / f"{baseline_id}-rev{old_rev}.json"
        atomic_write_json(snap_path, current_baseline)

        updated_ev = dict(current_baseline.get("verified_evidence", {}))
        final_hw = resolved_int_hw or verified_hw
        if not skip_hw_check and final_hw:
            updated_ev = {
                "run_tag": final_hw["run_tag"],
                "verdict": "PASS",
                "markers": final_hw["actual_present"],
                "plugbench_evidence_path": final_hw["plugbench_evidence_path"],
                "promoted_by_lane": lane_id,
            }

        new_baseline = {
            "schema_version": 1,
            "baseline_id": baseline_id,
            "revision": new_rev,
            "updated_at": now_iso(),
            "description": current_baseline.get("description", ""),
            "layers": merged_layers,
            "capabilities": resolved_merged["capabilities"],
            "boot_args": merged_args,
            "verified_evidence": updated_ev,
        }
        if "release_manifests" in current_baseline:
            new_baseline["release_manifests"] = resolved_merged["manifests"]
            new_baseline["release_vendor_sha256"] = current_baseline["release_vendor_sha256"]
        atomic_write_json(baseline_path, new_baseline)

        git_head_after = _git(kit_root, "rev-parse", "--short", "HEAD")
        audit_entry = {
            "timestamp": now_iso(),
            "action": "promote",
            "baseline_id": baseline_id,
            "from_rev": old_rev,
            "to_rev": new_rev,
            "lane_id": lane_id,
            "owner": lane.get("owner", "unknown"),
            "stale_base_merged": stale_base,
            "code_merged": code_merged,
            "layer_overrides": lane.get("layer_overrides", {}),
            "params_diff": resolved_merged["params_diff"],
            "run_tag": updated_ev.get("run_tag"),
            "main_git_before": git_head_after,
        }
        _append_audit_log(kit_root, audit_entry)

        _git(kit_root, "add", f"baselines/{baseline_id}.json", "archive/")
        _git(
            kit_root,
            "commit",
            "-m",
            f"promote({baseline_id}): rev{old_rev}->rev{new_rev} from lane {lane_id}",
        )
        main_commit = _git(kit_root, "rev-parse", "HEAD")

        return {
            "ok": True,
            "baseline_id": baseline_id,
            "from_rev": old_rev,
            "to_rev": new_rev,
            "stale_base_merged": stale_base,
            "code_merged": code_merged,
            "main_commit": main_commit,
            "layers": merged_layers,
            "capabilities": resolved_merged["capabilities"],
        }


def rollback_baseline(kit_root: Path, baseline_id: str, to_rev: int) -> dict[str, Any]:
    """Restore a previously archived baseline snapshot atomically under lock."""
    with _promote_lock(kit_root):
        baseline_path = kit_root / "baselines" / f"{baseline_id}.json"
        snap_path = kit_root / "archive" / "baselines" / f"{baseline_id}-rev{to_rev}.json"
        if not baseline_path.is_file():
            raise KitError(f"Unknown baseline: {baseline_id}", code="unknown_baseline")
        if not snap_path.is_file():
            raise KitError(f"Snapshot not found: {snap_path}", code="snapshot_not_found")
        if _worktree_is_dirty(kit_root):
            raise KitError("Kit root main working tree has uncommitted changes", code="dirty_main")

        current = load_json(baseline_path)
        target = load_json(snap_path)
        old_rev = int(current["revision"])
        new_rev = old_rev + 1

        atomic_write_json(kit_root / "archive" / "baselines" / f"{baseline_id}-rev{old_rev}.json", current)
        restored = dict(target)
        restored["revision"] = new_rev
        restored["updated_at"] = now_iso()
        atomic_write_json(baseline_path, restored)

        _append_audit_log(kit_root, {
            "timestamp": now_iso(),
            "action": "rollback",
            "baseline_id": baseline_id,
            "from_rev": old_rev,
            "to_rev": new_rev,
            "restored_snapshot_rev": to_rev,
        })
        _git(kit_root, "add", f"baselines/{baseline_id}.json", "archive/")
        _git(kit_root, "commit", "-m", f"rollback({baseline_id}): rev{old_rev}->rev{new_rev} (snapshot rev{to_rev})")
        return {"ok": True, "baseline_id": baseline_id, "from_rev": old_rev, "to_rev": new_rev, "restored_snapshot_rev": to_rev}
