"""Plugbench hardware execution bridge and Baseline Marker Diff (`nt01 run`)."""
from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import KitError, atomic_write_json, load_json, now_iso
from .lane import load_baseline


def plugbench_device_state(url: str | None = None) -> dict[str, Any]:
    if url is None:
        url = (os.environ.get("VELOBENCH_URL") or os.environ.get("PLUGBENCH_URL", "http://127.0.0.1:8770")).rstrip("/") + "/api/devices/qvanise/state"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))["state"]
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError) as exc:
        raise KitError(f"Failed to query plugbench device state: {exc}", code="plugbench_unreachable") from exc


def compute_marker_diff(baseline_markers: list[str], actual_markers_map: dict[str, bool]) -> dict[str, Any]:
    actual_true = sorted(k for k, v in actual_markers_map.items() if v)
    base_set = set(baseline_markers)
    actual_set = set(actual_true)
    return {
        "baseline_expected": sorted(base_set),
        "actual_present": actual_true,
        "gained": sorted(actual_set - base_set),
        "lost": sorted(base_set - actual_set),
    }


def run_lane_on_device(
    kit_root: Path,
    lane_id: str,
    *,
    expect: list[str] | None = None,
    timeout: int = 600,
    dry_run: bool = False,
) -> dict[str, Any]:
    lane_dir = kit_root / "lanes" / lane_id
    lane = load_json(lane_dir / "lane.json")
    receipt = load_json(lane_dir / "out" / "build-receipt.json")
    if not receipt.get("gate1_ok"):
        raise KitError(f"Lane {lane_id} has not passed Gate 1 pack", code="gate1_missing")

    baseline = load_baseline(kit_root, lane["base_baseline"])
    base_markers = list(baseline.get("verified_evidence", {}).get("markers", []))
    mandatory = base_markers or ["A.guard_nt01", "A.uefi_handoff"]
    expect_list = sorted(set(mandatory) | set(expect or []))

    plugbench_root = Path(os.environ["VELOKIT_BENCH_DIR"]).resolve() if os.environ.get("VELOKIT_BENCH_DIR") else (kit_root / "vendor" / "velobench").resolve() if (kit_root / "vendor" / "velobench").exists() else (kit_root / "vendor" / "plugbench").resolve()
    run_task = plugbench_root / "tools" / "run_task.py"
    image_path = Path(receipt["image_path"])
    tag = receipt["run_tag"]

    owner = str(lane.get("owner") or "agent").strip()
    agent_name = owner if owner.endswith(lane_id) else f"{owner}_{lane_id}"

    cmd = [
        "python3", str(run_task),
        "--image", str(image_path),
        "--tag", tag,
        "--line", "A",
        "--agent", agent_name,
        "--question", f"[{lane_id}] baseline={lane['base_baseline']} rev={lane['base_revision']}",
        "--goal", f"Verify {len(expect_list)} markers on lane {lane_id}",
        "--timeout", str(timeout),
    ]
    for m in expect_list:
        cmd.extend(["--expect", m])

    if dry_run:
        return {
            "dry_run": True,
            "lane_id": lane_id,
            "run_tag": tag,
            "image": str(image_path),
            "expect": expect_list,
            "command": cmd,
        }

    dev_state = plugbench_device_state()
    if dev_state.get("needs_physical"):
        raise KitError(
            f"Device qvanise requires physical intervention (state={dev_state.get('state')})",
            code="device_needs_physical",
            details=dev_state,
        )

    proc = subprocess.run(cmd, capture_output=True, text=True)
    ev_src = plugbench_root / "artifacts" / "qvanise" / tag / "evidence.json"
    if not ev_src.is_file():
        raise KitError(
            f"plugbench run finished (rc={proc.returncode}) without producing {ev_src}\n{proc.stdout}\n{proc.stderr}",
            code="missing_evidence",
        )

    raw_ev = load_json(ev_src)
    markers_map = raw_ev.get("markers", {})
    diff = compute_marker_diff(base_markers, markers_map)

    # Parse verdict from run_task output (PASS / FAIL / INCONCLUSIVE)
    verdict = "UNKNOWN"
    for line in proc.stdout.splitlines():
        if "verdict=" in line:
            verdict = line.split("verdict=", 1)[1].strip().split()[0]

    record = {
        "schema_version": 1,
        "recorded_at": now_iso(),
        "lane_id": lane_id,
        "run_tag": tag,
        "receipt_image_sha256": receipt["image_sha256"],
        "verdict": verdict,
        "rc": proc.returncode,
        "panic": bool(raw_ev.get("panic", False)),
        "expect": expect_list,
        "baseline_diff": diff,
        "plugbench_evidence_path": str(ev_src),
        "stdout_tail": proc.stdout.splitlines()[-15:],
    }
    atomic_write_json(lane_dir / "evidence.json", record)
    return record
