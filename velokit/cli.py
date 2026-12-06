"""CLI entrypoint for `nt01`."""
from __future__ import annotations

import argparse
import re
import json
import sys
from pathlib import Path
from typing import Any

from . import KitError, find_kit_root
from .lane import (
    build_firmware_in_lane,
    clean_lane,
    list_baselines,
    list_lanes,
    load_baseline,
    set_lane_layer,
    start_lane,
)
from .publish import publish, mac_host
from .pack import pack_lane
from .promote import promote_lane, rollback_baseline
from .runner import plugbench_device_state, run_lane_on_device
from .store import ingest_files, ingest_from_fat


def _emit(payload: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif isinstance(payload, dict):
        print(json.dumps(payload, indent=2, ensure_ascii=False))


def _cmd_status(args: argparse.Namespace) -> dict[str, Any]:
    root = find_kit_root(args.root)
    bl = list_baselines(root)
    lanes = list_lanes(root)
    try:
        dev = plugbench_device_state()
        pb = {"reachable": True, "state": dev.get("state"), "needs_physical": dev.get("needs_physical")}
    except KitError as exc:
        pb = {"reachable": False, "error": exc.message}
    return {
        "ok": True,
        "kit_root": str(root),
        "default_baseline": bl["default_baseline"],
        "baselines": bl["baselines"],
        "active_lanes": lanes,
        "plugbench": pb,
    }


def _cmd_describe(args: argparse.Namespace) -> dict[str, Any]:
    root = find_kit_root(args.root)
    return {"ok": True, "baseline": load_baseline(root, args.baseline)}


def _cmd_ingest(args: argparse.Namespace) -> dict[str, Any]:
    root = find_kit_root(args.root)
    if not re.fullmatch(r"[0-9a-f]{7,40}", args.commit):
        raise KitError("--commit must be a git source commit sha (7-40 hex), not unknown", code="missing_commit")
    import subprocess
    chk = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", args.commit + "^{commit}"], capture_output=True)
    if chk.returncode != 0:
        raise KitError(f"--commit {args.commit} is not a reachable commit in the nt01-ios repo; commit the source and merge it to a tracked branch first", code="commit_not_reachable")
    if args.xnu_commit is not None and (args.layer != "kernel" or not re.fullmatch(r"[0-9a-f]{40}", args.xnu_commit)):
        raise KitError("--xnu-commit requires a full 40-digit commit SHA and a kernel layer", code="invalid_xnu_commit")
    provenance = {"source_commit": chk.stdout.decode().strip(), "xnu_commit": args.xnu_commit}
    caps: dict[str, Any] = {}
    if args.console_on_screen is not None:
        caps["xnu_console_on_screen"] = args.console_on_screen == "true"
    if args.gmu_oas_bits is not None:
        caps["gmu_oas_bits"] = args.gmu_oas_bits
    if args.uefi_reads_toml is not None:
        caps["uefi_reads_unixnu_toml"] = args.uefi_reads_toml == "true"
    if args.uefi_high_mem is not None:
        caps["uefi_high_mem_dxe"] = args.uefi_high_mem == "true"
    if args.boot_args_compressed is not None:
        caps["boot_args_compressed"] = args.boot_args_compressed == "true"

    if args.from_fat:
        manifest = ingest_from_fat(
            root, args.layer, args.manifest_id, Path(args.from_fat).resolve(),
            capabilities=caps, builder=args.builder, notes=args.notes, **provenance,
        )
        return {"ok": True, "manifest": manifest}

    files: dict[str, Path] = {}
    for item in args.file:
        if "=" in item:
            name, path_s = item.split("=", 1)
        else:
            p = Path(item)
            name, path_s = p.name, item
        files[name] = Path(path_s).resolve()
    if not files:
        raise KitError("Specify --from-fat or one or more --file [name=]path", code="missing_args")

    manifest = ingest_files(
        root, args.layer, args.manifest_id, files,
        capabilities=caps, builder=args.builder, notes=args.notes, **provenance,
    )
    return {"ok": True, "manifest": manifest}


def _cmd_lane(args: argparse.Namespace) -> dict[str, Any]:
    root = find_kit_root(args.root)
    if args.lane_cmd == "start":
        meta = start_lane(
            root, args.lane_id, baseline_id=args.baseline, owner=args.owner,
            with_worktree=args.with_worktree,
        )
        return {"ok": True, "lane": meta}
    if args.lane_cmd == "list":
        return {"ok": True, "lanes": list_lanes(root)}
    if args.lane_cmd == "use":
        meta = set_lane_layer(root, args.lane_id, args.layer, args.manifest)
        return {"ok": True, "lane": meta}
    if args.lane_cmd == "clean":
        res = clean_lane(root, args.lane_id)
        return {"ok": True, **res}
    raise KitError(f"Unknown lane subcommand: {args.lane_cmd}", code="invalid_command")


def _cmd_build_fw(args: argparse.Namespace) -> dict[str, Any]:
    root = find_kit_root(args.root)
    manifest = build_firmware_in_lane(
        root,
        args.lane,
        manifest_id=args.manifest_id,
        uefi_reads_toml=not args.no_toml_support,
        uefi_high_mem_dxe=not args.no_high_mem,
        notes=args.notes,
    )
    return {"ok": True, "manifest": manifest}


def _cmd_pack(args: argparse.Namespace) -> dict[str, Any]:
    root = find_kit_root(args.root)
    receipt = pack_lane(
        root, args.lane, tag_override=args.tag, allow_unsafe_args=args.allow_unsafe_args,
    )
    return {"ok": True, "receipt": receipt}


def _cmd_run(args: argparse.Namespace) -> dict[str, Any]:
    root = find_kit_root(args.root)
    res = run_lane_on_device(
        root, args.lane, expect=args.expect or None, timeout=args.timeout, dry_run=args.dry_run,
    )
    return {"ok": True, **res}


def _cmd_promote(args: argparse.Namespace) -> dict[str, Any]:
    root = find_kit_root(args.root)
    ev_p = Path(args.integration_evidence).resolve() if args.integration_evidence else None
    result = promote_lane(
        root,
        args.lane,
        skip_hw_check=bool(getattr(args, "internal_skip_hw_check", False)),
        force_layer=args.force_layer,
        integration_evidence_path=ev_p,
        integration_tag=args.integration_tag,
    )
    if mac_host(root):
        try:
            result["publication"] = publish(root)
        except Exception as exc:
            raise KitError(f"Local promotion {result['main_commit']} succeeded. Retry nt01 publish: {exc}",
                           code="publication_pending", details=result) from exc
    return result


def _cmd_publish(args: argparse.Namespace) -> dict[str, Any]:
    return {"ok": True, **publish(find_kit_root(args.root), args.lane)}


def _cmd_rollback(args: argparse.Namespace) -> dict[str, Any]:
    root = find_kit_root(args.root)
    return rollback_baseline(root, args.baseline, args.to_rev)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="nt01", description="NT01 multi-agent firmware & payload pipeline CLI")
    ap.add_argument("--root", default=None, help="Explicit nt01-kit root directory")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Show active baselines, lanes, and plugbench state")
    p_st.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_st.set_defaults(func=_cmd_status)

    p_desc = sub.add_parser("describe", help="Show full baseline specification")
    p_desc.add_argument("baseline")
    p_desc.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_desc.set_defaults(func=_cmd_describe)

    p_ing = sub.add_parser("ingest", help="Ingest immutable blobs into store/ and write manifest")
    p_ing.add_argument("layer", choices=["firmware", "kernel", "adt"])
    p_ing.add_argument("manifest_id")
    p_ing.add_argument("--from-fat", default=None, help="Extract kernel/adt files from existing FAT16 payload.img")
    p_ing.add_argument("--file", action="append", default=[], help="[logical_name=]path")
    p_ing.add_argument("--commit", required=True, help="git source commit sha of the code that produced these blobs (required)")
    p_ing.add_argument("--xnu-commit", help="full nt01-xnu source commit SHA for a kernel, required at promotion")
    p_ing.add_argument("--builder", default="manual-ingest")
    p_ing.add_argument("--notes", default="")
    p_ing.add_argument("--console-on-screen", choices=["true", "false"], default=None)
    p_ing.add_argument("--gmu-oas-bits", type=int, default=None)
    p_ing.add_argument("--uefi-reads-toml", choices=["true", "false"], default=None)
    p_ing.add_argument("--uefi-high-mem", choices=["true", "false"], default=None)
    p_ing.add_argument("--boot-args-compressed", choices=["true", "false"], default=None)
    p_ing.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_ing.set_defaults(func=_cmd_ingest)

    p_lane = sub.add_parser("lane", help="Manage isolated parallel lanes")
    p_lane.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    lsub = p_lane.add_subparsers(dest="lane_cmd", required=True)

    pl_start = lsub.add_parser("start", help="Create a new isolated lane")
    pl_start.add_argument("lane_id")
    pl_start.add_argument("--from", dest="baseline", required=True)
    pl_start.add_argument("--owner", default="agent")
    pl_start.add_argument("--with-worktree", action=argparse.BooleanOptionalAction, default=True)
    pl_start.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    pl_start.set_defaults(func=_cmd_lane)

    pl_list = lsub.add_parser("list", help="List lanes")
    pl_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    pl_list.set_defaults(func=_cmd_lane)

    pl_use = lsub.add_parser("use", help="Override a layer manifest in a lane")
    pl_use.add_argument("lane_id")
    pl_use.add_argument("--layer", required=True, choices=["firmware", "kernel", "adt"])
    pl_use.add_argument("manifest")
    pl_use.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    pl_use.set_defaults(func=_cmd_lane)

    pl_clean = lsub.add_parser("clean", help="Delete a lane and its worktree")
    pl_clean.add_argument("lane_id")
    pl_clean.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    pl_clean.set_defaults(func=_cmd_lane)

    p_bf = sub.add_parser("build-fw", help="Build UEFI firmware inside lane and ingest into store")
    p_bf.add_argument("--lane", required=True)
    p_bf.add_argument("--manifest-id", default=None)
    p_bf.add_argument("--no-toml-support", action="store_true")
    p_bf.add_argument("--no-high-mem", action="store_true")
    p_bf.add_argument("--notes", default="")
    p_bf.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_bf.set_defaults(func=_cmd_build_fw)

    p_pack = sub.add_parser("pack", help="Verify Gate 1 contracts and build lane boot.img")
    p_pack.add_argument("--lane", required=True)
    p_pack.add_argument("--tag", default=None)
    p_pack.add_argument("--allow-unsafe-args", action="store_true")
    p_pack.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_pack.set_defaults(func=_cmd_pack)

    p_run = sub.add_parser("run", help="Submit packed lane image to plugbench")
    p_run.add_argument("--lane", required=True)
    p_run.add_argument("--expect", action="append", default=[])
    p_run.add_argument("--timeout", type=int, default=600)
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_run.set_defaults(func=_cmd_run)

    p_prom = sub.add_parser("promote", help="Autonomously rebase/merge/verify and promote lane to main")
    p_prom.add_argument("--lane", required=True)
    p_prom.add_argument("--internal-skip-hw-check", action="store_true", help=argparse.SUPPRESS)
    p_prom.add_argument("--force-layer", action="store_true")
    p_prom.add_argument("--integration-tag", default=None)
    p_prom.add_argument("--integration-evidence", default=None)
    p_prom.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_prom.set_defaults(func=_cmd_promote)

    pub = sub.add_parser("publish", help="Publish main and refresh the Mac template; optionally synchronize a lane")
    pub.add_argument("--lane")
    pub.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    pub.set_defaults(func=_cmd_publish)

    p_rb = sub.add_parser("rollback", help="Restore an archived baseline revision")
    p_rb.add_argument("baseline")
    p_rb.add_argument("--to-rev", required=True, type=int)
    p_rb.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_rb.set_defaults(func=_cmd_rollback)

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    as_json = bool(getattr(args, "json", False))
    try:
        res = args.func(args)
        _emit(res, as_json)
        return 0
    except KitError as exc:
        if as_json:
            print(json.dumps(exc.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"ERROR [{exc.code}]: {exc.message}", file=sys.stderr)
            if exc.details is not None:
                print(json.dumps(exc.details, indent=2, ensure_ascii=False), file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        if as_json:
            print(json.dumps({"ok": False, "code": "unexpected", "error": str(exc)}, indent=2))
        else:
            print(f"UNEXPECTED ERROR: {exc}", file=sys.stderr)
        return 1
