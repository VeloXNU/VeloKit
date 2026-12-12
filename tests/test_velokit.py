"""Offline unit, contract, worktree rebase, 3-way merge, and concurrency tests for nt01-kit."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from velokit import KitError, atomic_write_json, load_json  # noqa: E402
from velokit.adt import inspect_adt_bytes  # noqa: E402
from velokit.bootargs_codec import (  # noqa: E402
    B85_ALPHABET,
    BOOTARGS_DICT_V1,
    MAX_WIRE_BOOT_ARGS_LEN,
    decode_boot_args,
    encode_boot_args,
)
from velokit.lane import start_lane  # noqa: E402
from velokit.pack import resolve_effective_spec  # noqa: E402
from velokit.params import (  # noqa: E402
    parse_boot_args_str,
    render_boot_args,
    render_unixnu_toml,
    render_wire_boot_args,
    three_way_merge_boot_args,
)
from velokit.promote import promote_lane, rollback_baseline  # noqa: E402
from velokit.runner import run_lane_on_device  # noqa: E402
from velokit.store import ingest_files, load_manifest, verify_manifest  # noqa: E402


def _make_fake_adt_bytes(*, window_bytes: int, include_gpuaddon: bool = True) -> bytes:
    """Construct a valid minimal binary Apple DeviceTree with /chosen and /chosen/memory-map."""
    import struct

    def pad4(b: bytes) -> bytes:
        rem = len(b) & 3
        return b + (b"\x00" * (4 - rem) if rem else b"")

    def prop(name: str, val: bytes) -> bytes:
        k = name.encode("latin1")[:31].ljust(32, b"\x00")
        return k + struct.pack("<I", len(val)) + pad4(val)

    def node(props: list[bytes], children: list[bytes]) -> bytes:
        return struct.pack("<II", len(props), len(children)) + b"".join(props) + b"".join(children)

    mm_props = [prop("name", b"memory-map\x00"), prop("RAMDisk", b"\x00" * 16), prop("TrustCache", b"\x00" * 16), prop("RootPolicies", b"\x00" * 16)]
    if include_gpuaddon:
        mm_props.append(prop("GpuAddon", b"\x00" * 16))
    mm_node = node(mm_props, [])
    chosen_node = node([
        prop("name", b"chosen\x00"),
        prop("darwinboot-memory-size", struct.pack("<Q", window_bytes)),
    ], [mm_node])
    return node([prop("name", b"device-tree\x00")], [chosen_node])


def _clone_isolated_repo(tmp_dir: Path) -> Path:
    """Create a self-contained ephemeral git repo with synthetic store & VeloBench fixture."""
    import struct as _st
    repo = tmp_dir / "kit"
    repo.mkdir(parents=True, exist_ok=True)
    shutil.copytree(KIT_ROOT / "velokit", repo / "velokit")
    shutil.copytree(KIT_ROOT / "bin", repo / "bin")
    (repo / "lanes").mkdir()
    (repo / "archive" / "baselines").mkdir(parents=True)
    (repo / "archive" / "promotions.jsonl").write_text("", encoding="utf-8")
    (repo / "baselines").mkdir()
    dummy = tmp_dir / "dummy_blob.bin"
    dummy.write_bytes(b"\xcf\xfa\xed\xfe" + b"velokit-fixture")
    adt_6g = tmp_dir / "kernel.macho.adt"
    adt_6g.write_bytes(_make_fake_adt_bytes(window_bytes=6144 * 1024 * 1024, include_gpuaddon=False))

    fw_m = ingest_files(repo, "firmware", "fw-fixture", {"SILICIUM_UEFI.fd": dummy},
                        capabilities={"uefi_reads_unixnu_toml": True, "uefi_high_mem_dxe": True})
    k_m = ingest_files(repo, "kernel", "k-fixture",
                       {"kernel.macho": dummy, "kernel.macho.initrd": dummy,
                        "kernel.macho.trustcache": dummy, "kernel.macho.vroot": dummy},
                       capabilities={"boot_args_compressed": True, "xnu_console_on_screen": False, "gmu_oas_bits": 32})
    adt_m = ingest_files(repo, "adt", "adt-fixture", {"kernel.macho.adt": adt_6g})

    verified_tag = "0x6ba95a0a"
    req_markers = ["A.bootargs_from_toml", "A.backboardd_uiw1", "A.springboard_uiw1"]
    for bl_id in ("desktop-common", "gpu-console"):
        atomic_write_json(repo / "baselines" / f"{bl_id}.json", {
            "schema_version": 1,
            "baseline_id": bl_id,
            "revision": 1,
            "updated_at": "2026-12-06T00:00:00+00:00",
            "layers": {"firmware": fw_m["ref"], "kernel": k_m["ref"], "adt": adt_m["ref"]},
            "capabilities": {"uefi_reads_unixnu_toml": True, "uefi_high_mem_dxe": True, "boot_args_compressed": True, "xnu_window_mib": 6144, "wdt_bark_ms": 30000, "wdt_bite_ms": 45000},
            "boot_args": {"debug": "0x14e", "uefi-watchdog": "1", "autoreset": "180"},
            "verified_evidence": {"run_tag": verified_tag, "verdict": "PASS", "markers": req_markers},
        })
    atomic_write_json(repo / "baselines" / "CURRENT.json", {"default_baseline": "desktop-common"})

    # Synthetic VeloBench fixture with valid RAMCON dump.bin + parser.py for Gate 2 promote verification
    pb = repo / "vendor" / "velobench"
    (pb / "tools").mkdir(parents=True)
    (pb / "tools" / "run_task.py").write_text("# mock\n", encoding="utf-8")
    (pb / "devices" / "qvanise").mkdir(parents=True)
    (pb / "devices" / "qvanise" / "parser.py").write_text(
        "import json, struct, sys\n"
        "from pathlib import Path\n"
        "def parse_bytes(raw: bytes, *, run_tag=None):\n"
        "    tag_val, = _st_u(raw, 0x1801F0)\n"
        "    tag_s = f'0x{tag_val:08x}'\n"
        "    return {'run_tag': tag_s, 'panic': False, 'markers': {'A.bootargs_from_toml': True, 'A.backboardd_uiw1': True, 'A.springboard_uiw1': True}}\n"
        "def _st_u(b, off): return struct.unpack_from('<I', b, off)\n"
        "if __name__ == '__main__':\n"
        "    p = Path(sys.argv[1])\n"
        "    print(json.dumps(parse_bytes(p.read_bytes())))\n",
        encoding="utf-8",
    )
    art = pb / "artifacts" / "qvanise" / verified_tag
    art.mkdir(parents=True)
    dump_buf = bytearray(2 * 1024 * 1024)
    _st.pack_into("<I", dump_buf, 0x1801F0, int(verified_tag, 16))
    (art / "dump.bin").write_bytes(bytes(dump_buf))
    (art / "phase.log").write_text('{"recovery_events": [{"result": "recovered", "state": "android"}]}\n', encoding="utf-8")
    (repo / ".gitignore").write_text("store\nlanes\nvendor\n**/__pycache__/\n*.pyc\n.nt01-promote.lock\n.velokit-promote.lock\n", encoding="utf-8")

    # Mock minimal src/ and vendor/ build scripts for pack_resolved during promote integration tests
    (repo / "vendor" / "capture-nt01-1.0.31").mkdir(parents=True, exist_ok=True)
    (repo / "vendor" / "unixnu-core" / "scripts").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "board" / "scripts").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "kernel").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "layout.toml").write_text("# mock\n", encoding="utf-8")
    (repo / "src" / "board" / "scripts" / "make-payload-fat.py").write_text(
        "import sys\nfrom pathlib import Path\n"
        "out = Path(sys.argv[sys.argv.index('--out') + 1])\n"
        "out.parent.mkdir(parents=True, exist_ok=True)\n"
        "out.write_bytes(b'MOCKFAT')\n",
        encoding="utf-8",
    )
    (repo / "src" / "kernel" / "check-display.py").write_text("pass\n", encoding="utf-8")
    (repo / "src" / "unique-tag.py").write_text(f"print('{verified_tag}')\n", encoding="utf-8")
    (repo / "src" / "verify-guard-split.py").write_text("pass\n", encoding="utf-8")
    (repo / "src" / "board" / "scripts" / "build-mu-entry.py").write_text(
        "import hashlib, json, sys\nfrom pathlib import Path\n"
        "fd_path = Path(sys.argv[2])\n"
        "wrapped = Path(sys.argv[6])\n"
        "wrapped.mkdir(parents=True, exist_ok=True)\n"
        "img = wrapped / 'nt01-mu-guard.host-only.img'\n"
        "img_bytes = b'MOCK-WRAPPED-IMG'\n"
        "img.write_bytes(img_bytes)\n"
        "tag = '0x6ba95a0a'\n"
        "for a in sys.argv:\n"
        "    if a.startswith('NT01_RUN_TAG='): tag = a.split('=', 1)[1]\n"
        "manifest = {\n"
        "  'constants': {'WDT_BARK_MS': 30000, 'WDT_BITE_MS': 45000, 'NT01_RUN_TAG': tag},\n"
        "  'fd_sha256': hashlib.sha256(fd_path.read_bytes()).hexdigest(),\n"
        "  'artifact_sha256': hashlib.sha256(img_bytes).hexdigest(),\n"
        "  'artifact_bytes': len(img_bytes),\n"
        "}\n"
        "(wrapped / 'guard-manifest.json').write_text(json.dumps(manifest), encoding='utf-8')\n",
        encoding="utf-8",
    )

    subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "test-bot"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@local"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init fixture"], check=True)
    return repo


def _fake_gate1_and_gate2_for_param_lane(repo: Path, lane_id: str, tag: str = "0xdeadbeef") -> None:
    """Fast Gate 1 receipt + Gate 2 PASS marker helper using real resolve_effective_spec."""
    from velokit import sha256_bytes, sha256_file
    lane_dir = repo / "lanes" / lane_id
    lane = load_json(lane_dir / "lane.json")
    baseline = load_json(repo / "baselines" / f"{lane['base_baseline']}.json")
    ovr_path = lane_dir / "params.override.toml"
    import tomllib
    ovr = tomllib.loads(ovr_path.read_text(encoding="utf-8")) if ovr_path.is_file() else {}
    resolved = resolve_effective_spec(repo, baseline, layer_overrides=lane.get("layer_overrides", {}), override_doc=ovr)

    out_dir = lane_dir / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    img_path = out_dir / "wrapped" / "nt01-mu-guard.host-only.img"
    img_path.parent.mkdir(parents=True, exist_ok=True)
    img_path.write_bytes(b"FAKE-IMG-" + lane_id.encode())
    img_sha = sha256_file(img_path)

    atomic_write_json(out_dir / "build-receipt.json", {
        "schema_version": 1,
        "lane_id": lane_id,
        "run_tag": tag,
        "layers": resolved["layers"],
        "boot_args": resolved["boot_args"],
        "rendered_boot_args": resolved["rendered_boot_args"],
        "image_path": str(img_path),
        "image_sha256": img_sha,
        "lane_json_sha256": sha256_file(lane_dir / "lane.json"),
        "override_toml_sha256": sha256_file(ovr_path) if ovr_path.is_file() else sha256_bytes(b""),
        "source_tree": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=lane_dir / lane["worktree"], text=True).strip() if lane.get("worktree") else None,
        "gate1_ok": True,
    })

    base_markers = list(baseline.get("verified_evidence", {}).get("markers", []))
    atomic_write_json(lane_dir / "evidence.json", {
        "schema_version": 1,
        "lane_id": lane_id,
        "run_tag": tag,
        "receipt_image_sha256": img_sha,
        "verdict": "PASS",
        "panic": False,
        "baseline_diff": {
            "baseline_expected": base_markers,
            "actual_present": base_markers,
            "gained": [],
            "lost": [],
        },
        "plugbench_evidence_path": f"mock/{tag}/evidence.json",
    })


class Nt01KitTest(unittest.TestCase):
    def test_store_ingest_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "baselines").mkdir()
            f1 = root / "kernel.macho"
            f1.write_bytes(b"\xcf\xfa\xed\xfe" + b"payload-a")
            m = ingest_files(
                root, "kernel", "k-test", {"kernel.macho": f1},
                capabilities={"xnu_console_on_screen": True, "gmu_oas_bits": 36},
            )
            self.assertEqual(m["ref"], "manifest:kernel/k-test")
            sha = m["blobs"]["kernel.macho"]["sha256"]
            bpath = root / "store" / "blobs" / "sha256" / sha[:2] / sha
            self.assertTrue(bpath.is_file())
            self.assertEqual(stat.S_IMODE(bpath.stat().st_mode), 0o444)

            # Verify immutable manifest cannot be overwritten
            with self.assertRaises(KitError) as ctx:
                ingest_files(root, "kernel", "k-test", {"kernel.macho": f1})
            self.assertEqual(ctx.exception.code, "already_exists")

            # Verify tamper detection
            os.chmod(bpath, 0o644)
            bpath.write_bytes(b"corrupted")
            with self.assertRaises(KitError) as ctx2:
                verify_manifest(root, "kernel/k-test", "kernel")
            self.assertEqual(ctx2.exception.code, "corrupt_blob")

    def test_adt_parser(self) -> None:
        adt_336 = _make_fake_adt_bytes(window_bytes=336 * 1024 * 1024, include_gpuaddon=True)
        info_336 = inspect_adt_bytes(adt_336)
        self.assertEqual(info_336["xnu_window_mib"], 336)
        self.assertIn("kernel.macho.gpuaddon", info_336["required_sidecars"])

        adt_6g = _make_fake_adt_bytes(window_bytes=6144 * 1024 * 1024, include_gpuaddon=False)
        info_6g = inspect_adt_bytes(adt_6g)
        self.assertEqual(info_6g["xnu_window_mib"], 6144)
        self.assertNotIn("kernel.macho.gpuaddon", info_6g["required_sidecars"])

    def test_params_3way_merge_and_limits(self) -> None:
        anc = parse_boot_args_str("debug=0x14e cpus=1 vsync=60 -no_slto_panic")
        cur = parse_boot_args_str("debug=0x14e cpus=8 vsync=60 -no_slto_panic")
        inc = parse_boot_args_str("debug=0x14e cpus=1 vsync=120 -no_slto_panic")
        merged, conflicts = three_way_merge_boot_args(anc, cur, inc)
        self.assertEqual(conflicts, [])
        self.assertEqual(merged["cpus"], "8")
        self.assertEqual(merged["vsync"], "120")

        # Same-key conflicting modification must fail cleanly
        inc_conflict = parse_boot_args_str("debug=0x14e cpus=4 vsync=60 -no_slto_panic")
        _, conflicts2 = three_way_merge_boot_args(anc, cur, inc_conflict)
        self.assertEqual(len(conflicts2), 1)
        self.assertEqual(conflicts2[0]["key"], "cpus")

        # vc-text-scale=3 blocked by safety rule
        with self.assertRaises(KitError) as ctx:
            render_boot_args({"debug": "0x14e", "vc-text-scale": "3"})
        self.assertEqual(ctx.exception.code, "unsafe_boot_arg")

        # >= 1024 byte limit blocked
        with self.assertRaises(KitError) as ctx2:
            render_boot_args({"longarg": "x" * 1020})
        self.assertEqual(ctx2.exception.code, "boot_args_too_long")

    def test_capability_contract_rejects_incompatible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "baselines").mkdir()
            (root / "dummy.bin").write_bytes(b"\xcf\xfa\xed\xfeabc")
            adt_6g = root / "kernel.macho.adt"
            adt_6g.write_bytes(_make_fake_adt_bytes(window_bytes=6144 * 1024 * 1024, include_gpuaddon=True))

            ingest_files(
                root, "firmware", "fw-no-himem", {"SILICIUM_UEFI.fd": root / "dummy.bin"},
                capabilities={"uefi_reads_unixnu_toml": False, "uefi_high_mem_dxe": False},
            )
            ingest_files(
                root, "firmware", "fw-himem-no-toml", {"SILICIUM_UEFI.fd": root / "dummy.bin"},
                capabilities={"uefi_reads_unixnu_toml": False, "uefi_high_mem_dxe": True},
            )
            ingest_files(
                root, "kernel", "k-missing-gpuaddon",
                {"kernel.macho": root / "dummy.bin", "kernel.macho.initrd": root / "dummy.bin",
                 "kernel.macho.trustcache": root / "dummy.bin", "kernel.macho.vroot": root / "dummy.bin"},
            )
            ingest_files(
                root, "kernel", "k-complete",
                {"kernel.macho": root / "dummy.bin", "kernel.macho.initrd": root / "dummy.bin",
                 "kernel.macho.trustcache": root / "dummy.bin", "kernel.macho.vroot": root / "dummy.bin",
                 "kernel.macho.gpuaddon": root / "dummy.bin"},
            )
            ingest_files(root, "adt", "adt-6g", {"kernel.macho.adt": adt_6g})

            base = {
                "baseline_id": "test",
                "revision": 1,
                "layers": {"firmware": "manifest:firmware/fw-no-himem", "kernel": "manifest:kernel/k-complete", "adt": "manifest:adt/adt-6g"},
                "boot_args": {"debug": "0x14e"},
            }
            with self.assertRaises(KitError) as e1:
                resolve_effective_spec(root, base)
            self.assertIn("uefi_high_mem_dxe", e1.exception.message)

            base["layers"]["firmware"] = "manifest:firmware/fw-himem-no-toml"
            with self.assertRaises(KitError) as e2:
                resolve_effective_spec(root, base, override_doc={"boot_args": {"set": {"cpus": "8"}}})
            self.assertIn("unixnu.toml", e2.exception.message)

            base["layers"]["kernel"] = "manifest:kernel/k-missing-gpuaddon"
            with self.assertRaises(KitError) as e3:
                resolve_effective_spec(root, base)
            self.assertIn("kernel.macho.gpuaddon", e3.exception.message)

    def test_runner_expect_is_additive_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _clone_isolated_repo(Path(tmp))
            start_lane(repo, "add-expect", baseline_id="desktop-common", owner="gemini")
            _fake_gate1_and_gate2_for_param_lane(repo, "add-expect", tag="0x6ba95a0a")
            res = run_lane_on_device(repo, "add-expect", expect=["A.gpu_gst1"], dry_run=True)
            self.assertIn("A.gpu_gst1", res["expect"])
            # All baseline mandatory markers remain enforced
            self.assertIn("A.backboardd_uiw1", res["expect"])
            self.assertIn("A.springboard_uiw1", res["expect"])
            self.assertIn("A.bootargs_from_toml", res["expect"])

    def test_promote_rejects_forged_evidence_and_requires_raw_dump(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _clone_isolated_repo(Path(tmp))
            start_lane(repo, "forge-test", baseline_id="desktop-common", owner="rogue-agent")
            # Forged lane evidence.json with fake run_tag must NEVER allow promote
            _fake_gate1_and_gate2_for_param_lane(repo, "forge-test", tag="0x6bffffff")
            with self.assertRaises(KitError) as err:
                promote_lane(repo, "forge-test")
            self.assertEqual(err.exception.code, "gate2_missing")

            # Bypassing hardware check without NT01_INTERNAL_TEST_MODE=1 must be forbidden
            old_env = os.environ.pop("NT01_INTERNAL_TEST_MODE", None)
            try:
                with self.assertRaises(KitError) as err_skip:
                    promote_lane(repo, "forge-test", skip_hw_check=True)
                self.assertEqual(err_skip.exception.code, "forbidden")
            finally:
                if old_env is not None:
                    os.environ["NT01_INTERNAL_TEST_MODE"] = old_env

    def test_parallel_lanes_autonomous_promote_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _clone_isolated_repo(Path(tmp))
            before_promos = len([l for l in (repo / "archive" / "promotions.jsonl").read_text().splitlines() if l])
            bl_before = load_json(repo / "baselines" / "desktop-common.json")
            orig_rev = int(bl_before["revision"])
            verified_tag = bl_before["verified_evidence"]["run_tag"]

            # Parallel lanes from desktop-common validated against current baseline's raw plugbench dump
            start_lane(repo, "lane-cpus8", baseline_id="desktop-common", owner="agent-a")
            start_lane(repo, "lane-vsync-code", baseline_id="desktop-common", owner="agent-b", with_worktree=True)
            start_lane(repo, "lane-conflict", baseline_id="desktop-common", owner="agent-c")

            # Agent A modifies boot_arg cpus=8
            (repo / "lanes" / "lane-cpus8" / "params.override.toml").write_text(
                '[boot_args.set]\ncpus = "8"\n', encoding="utf-8"
            )
            _fake_gate1_and_gate2_for_param_lane(repo, "lane-cpus8", tag=verified_tag)

            # Agent B modifies a file in worktree + sets vsync=120
            wt = repo / "lanes" / "lane-vsync-code" / "worktree"
            (wt / "LANE_B_MARKER.txt").write_text("parallel agent B change\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(wt), "add", "LANE_B_MARKER.txt"], check=True)
            subprocess.run(["git", "-C", str(wt), "commit", "-q", "-m", "Add lane B code change"], check=True)
            (repo / "lanes" / "lane-vsync-code" / "params.override.toml").write_text(
                '[boot_args.set]\nvsync = "120"\n', encoding="utf-8"
            )
            _fake_gate1_and_gate2_for_param_lane(repo, "lane-vsync-code", tag=verified_tag)

            # Agent C introduces conflicting cpus=4
            (repo / "lanes" / "lane-conflict" / "params.override.toml").write_text(
                '[boot_args.set]\ncpus = "4"\n', encoding="utf-8"
            )
            _fake_gate1_and_gate2_for_param_lane(repo, "lane-conflict", tag=verified_tag)

            # Promote A first using real raw dump verification: orig_rev -> orig_rev + 1
            res_a = promote_lane(repo, "lane-cpus8")
            self.assertEqual(res_a["to_rev"], orig_rev + 1)
            self.assertFalse(res_a["stale_base_merged"])

            # Without integration tag, stale-base promote B is blocked at Gate 3
            with self.assertRaises(KitError) as gate3_err:
                promote_lane(repo, "lane-vsync-code")
            self.assertEqual(gate3_err.exception.code, "integration_retest_required")
            self.assertTrue((repo / "lanes" / "lane-vsync-code" / "out-integration" / "wrapped" / "nt01-mu-guard.host-only.img").is_file())

            # Provide Gate 3 raw plugbench tag -> B rebases code & 3-way merges vsync=120 + cpus=8
            res_b = promote_lane(repo, "lane-vsync-code", integration_tag=verified_tag)
            self.assertEqual(res_b["to_rev"], orig_rev + 2)
            self.assertTrue(res_b["stale_base_merged"])
            self.assertTrue(res_b["code_merged"])
            self.assertTrue((repo / "LANE_B_MARKER.txt").is_file())

            bl_merged = load_json(repo / "baselines" / "desktop-common.json")
            self.assertEqual(bl_merged["boot_args"]["cpus"], "8")
            self.assertEqual(bl_merged["boot_args"]["vsync"], "120")

            # Conflict C must fail cleanly without corrupting mainline
            with self.assertRaises(KitError) as conf_err:
                promote_lane(repo, "lane-conflict")
            self.assertEqual(conf_err.exception.code, "param_conflict")

            # Rollback restores the original revision's boot arguments.
            rb = rollback_baseline(repo, "desktop-common", orig_rev)
            self.assertEqual(rb["to_rev"], orig_rev + 3)
            bl_restored = load_json(repo / "baselines" / "desktop-common.json")
            self.assertEqual(bl_restored["boot_args"], bl_before["boot_args"])

            promo_lines = [json.loads(line) for line in (repo / "archive" / "promotions.jsonl").read_text().splitlines() if line]
            self.assertEqual([p["action"] for p in promo_lines[before_promos:]], ["promote", "promote", "rollback"])

    def test_concurrent_flock_serialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _clone_isolated_repo(Path(tmp))
            start_lane(repo, "par-1", baseline_id="gpu-console", owner="p1")
            start_lane(repo, "par-2", baseline_id="gpu-console", owner="p2")

            (repo / "lanes" / "par-1" / "params.override.toml").write_text('[boot_args.set]\ncpus = "4"\n', encoding="utf-8")
            (repo / "lanes" / "par-2" / "params.override.toml").write_text('[boot_args.set]\nlog = "1"\n', encoding="utf-8")
            _fake_gate1_and_gate2_for_param_lane(repo, "par-1", tag="0x6b100001")
            _fake_gate1_and_gate2_for_param_lane(repo, "par-2", tag="0x6b100002")

            # Without NT01_INTERNAL_TEST_MODE=1, CLI --internal-skip-hw-check must be rejected
            no_env = os.environ.copy()
            no_env.pop("NT01_INTERNAL_TEST_MODE", None)
            bad = subprocess.run(
                [sys.executable, str(KIT_ROOT / "bin" / "velokit"), "--root", str(repo),
                 "promote", "--lane", "par-1", "--internal-skip-hw-check", "--json"],
                env=no_env, capture_output=True, text=True,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("forbidden", bad.stdout + bad.stderr)

            test_env = os.environ.copy()
            test_env["NT01_INTERNAL_TEST_MODE"] = "1"
            p1 = subprocess.Popen(
                [sys.executable, str(KIT_ROOT / "bin" / "velokit"), "--root", str(repo),
                 "promote", "--lane", "par-1", "--internal-skip-hw-check", "--json"],
                env=test_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            p2 = subprocess.Popen(
                [sys.executable, str(KIT_ROOT / "bin" / "velokit"), "--root", str(repo),
                 "promote", "--lane", "par-2", "--internal-skip-hw-check", "--json"],
                env=test_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            out1, err1 = p1.communicate(timeout=30)
            out2, err2 = p2.communicate(timeout=30)
            self.assertEqual(p1.returncode, 0, msg=out1 + err1)
            self.assertEqual(p2.returncode, 0, msg=out2 + err2)

            final_bl = load_json(repo / "baselines" / "gpu-console.json")
            self.assertEqual(final_bl["revision"], 3)
            self.assertEqual(final_bl["boot_args"]["cpus"], "4")
            self.assertEqual(final_bl["boot_args"]["log"], "1")

    def test_compressed_boot_args_codec_and_contracts(self) -> None:
        import re
        qvanise_root = KIT_ROOT.parent / "UniXNU-qvanise"
        uefi_root = KIT_ROOT.parent / "uefi-qvanise"
        codec_h_path = qvanise_root / "kernel" / "package" / "Nt01BootArgsCodec.h"
        codec_c_path = qvanise_root / "kernel" / "package" / "Nt01BootArgsCodec.c"
        host_c_path = qvanise_root / "kernel" / "package" / "tests" / "bootargs_codec_host.c"
        toml_h_path = uefi_root / "firmware" / "mu" / "qvanisePkg" / "Nt01BootArgsToml.h"
        codec_h = codec_h_path.read_text(encoding="utf-8") if codec_h_path.is_file() else ""
        if codec_h:
            m_alpha = re.search(
                r"#define NT01_BOOTARGS_B85_ALPHABET\s*\\\s*\n((?:\s*\"[^\"]*\"\s*\\?\n?)+)",
            codec_h,
        )
            self.assertIsNotNone(m_alpha)
            c_alpha = "".join(re.findall(r'"([^"]*)"', m_alpha.group(1)))
            self.assertEqual(c_alpha, B85_ALPHABET)
            m_dict = re.search(
                r"#define NT01_BOOTARGS_DICT_V1\s*\\\s*\n((?:\s*\"[^\"]*\"\s*\\?\n?)+)",
                codec_h,
            )
            self.assertIsNotNone(m_dict)
            c_dict = "".join(re.findall(r'"([^"]*)"', m_dict.group(1))).encode("ascii")
            self.assertEqual(c_dict, BOOTARGS_DICT_V1)

        desktop = load_json(KIT_ROOT / "examples" / "qvanise" / "desktop-common.example.json")
        base_args = dict(desktop["boot_args"])
        plain_base = render_boot_args(
            base_args,
            allow_compressed=bool(desktop.get("capabilities", {}).get("boot_args_compressed")),
        )
        wire_base = encode_boot_args(plain_base)
        self.assertTrue(wire_base.startswith("zba1:"))
        self.assertLess(len(wire_base), min(512, len(plain_base) // 2))
        self.assertEqual(decode_boot_args(wire_base), plain_base)

        long_args = dict(base_args)
        for i in range(45):
            long_args[f"nt01-wifi-probe-{i:02d}"] = str(i * 7 + 1)
        long_args["nt01-zba-probe"] = "4242"
        plain_long, wire_long, compressed = render_wire_boot_args(long_args, compress=True)
        self.assertTrue(compressed)
        self.assertGreater(len(plain_long), 1800)
        self.assertLessEqual(len(wire_long), MAX_WIRE_BOOT_ARGS_LEN)
        self.assertEqual(decode_boot_args(wire_long), plain_long)

        if not (codec_c_path.is_file() and host_c_path.is_file() and toml_h_path.is_file()):
            return
        # Cross-verify Python encoder -> C decoder (ASan/UBSan) and UEFI TOML parser
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            c_bin = tmp_p / "bootargs_codec_host"
            subprocess.run(
                [
                    "clang", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined",
                    str(codec_c_path),
                    str(host_c_path),
                    "-lz", "-o", str(c_bin),
                ],
                check=True,
            )
            for sample in (
                plain_base,
                plain_long,
                " ".join(f"k{i:03d}=v{i:03d}" for i in range(180)),  # ~1600B non-dict
                plain_base + " " + " ".join(f"nt01-gpu-opt-{i:02d}={i}" for i in range(100)),  # ~3500B
            ):
                wire = encode_boot_args(sample)
                self.assertLessEqual(len(wire), MAX_WIRE_BOOT_ARGS_LEN)
                dec = subprocess.run([str(c_bin), "--decode"], input=wire, capture_output=True, text=True, check=True)
                self.assertEqual(dec.stdout, sample)

            # Verify Nt01BootArgsToml.h parses compressed unixnu.toml verbatim
            toml_text = render_unixnu_toml(long_args, compress=True)
            toml_bin = tmp_p / "toml_check"
            toml_c = tmp_p / "toml_check.c"
            toml_c.write_text(
                '#define NT01_HOST_TEST 1\n'
                f'#include "{toml_h_path}"\n'
                '#include <stdio.h>\n#include <string.h>\n'
                'int main(void) { char t[4096], out[2048]; size_t n = fread(t, 1, sizeof(t)-1, stdin); t[n]=0;\n'
                '  INTN rc = Nt01ExtractXnuBootArgs(t, n, out, sizeof(out)); if (rc <= 0) return 1;\n'
                '  fwrite(out, 1, (size_t)rc, stdout); return 0; }\n',
                encoding="utf-8",
            )
            subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", str(toml_c), "-o", str(toml_bin)], check=True)
            ext = subprocess.run([str(toml_bin)], input=toml_text, capture_output=True, text=True, check=True)
            self.assertEqual(ext.stdout, wire_long)

            # Contract test: kernel without boot_args_compressed rejects >1023B; kernel with capability accepts it
            root = tmp_p / "kit"
            (root / "baselines").mkdir(parents=True)
            (root / "dummy.bin").write_bytes(b"\xcf\xfa\xed\xfeabc")
            adt_6g = root / "kernel.macho.adt"
            adt_6g.write_bytes(_make_fake_adt_bytes(window_bytes=6144 * 1024 * 1024, include_gpuaddon=False))
            ingest_files(
                root, "firmware", "fw-ok", {"SILICIUM_UEFI.fd": root / "dummy.bin"},
                capabilities={"uefi_reads_unixnu_toml": True, "uefi_high_mem_dxe": True},
            )
            ingest_files(
                root, "kernel", "k-plain",
                {"kernel.macho": root / "dummy.bin", "kernel.macho.initrd": root / "dummy.bin",
                 "kernel.macho.trustcache": root / "dummy.bin", "kernel.macho.vroot": root / "dummy.bin"},
                capabilities={"boot_args_compressed": False},
            )
            ingest_files(
                root, "kernel", "k-zba",
                {"kernel.macho": root / "dummy.bin", "kernel.macho.initrd": root / "dummy.bin",
                 "kernel.macho.trustcache": root / "dummy.bin", "kernel.macho.vroot": root / "dummy.bin"},
                capabilities={"boot_args_compressed": True},
            )
            ingest_files(root, "adt", "adt-6g", {"kernel.macho.adt": adt_6g})
            base_spec = {
                "baseline_id": "test",
                "revision": 1,
                "layers": {"firmware": "manifest:firmware/fw-ok", "kernel": "manifest:kernel/k-plain", "adt": "manifest:adt/adt-6g"},
                "boot_args": long_args,
            }
            with self.assertRaises(KitError) as err_plain:
                resolve_effective_spec(root, base_spec)
            self.assertEqual(err_plain.exception.code, "contract_violation")
            self.assertIn("boot_args_compressed", err_plain.exception.message)

            base_spec["layers"]["kernel"] = "manifest:kernel/k-zba"
            res_zba = resolve_effective_spec(root, base_spec)
            self.assertTrue(res_zba["boot_args_compressed"])
            self.assertLessEqual(len(res_zba["wire_boot_args"]), MAX_WIRE_BOOT_ARGS_LEN)
            self.assertEqual(res_zba["rendered_boot_args"], plain_long)


if __name__ == "__main__":
    unittest.main()
