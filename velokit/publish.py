"""Publish the validated main branch and copy its data independently of Git."""
import fcntl
import json
import re
import sys
import shlex
import hashlib
import subprocess
import tempfile
from pathlib import Path

from . import KitError, load_json
from .store import verify_manifest

MAC_ROOT = "/Volumes/data/nt01-kit"


def run(args, cwd, **kwargs):
    try:
        kwargs.setdefault("stdout", sys.stderr)
        return subprocess.run(args, cwd=cwd, check=True, **kwargs)
    except subprocess.CalledProcessError as exc:
        raise KitError(f"Command failed ({exc.returncode}): {shlex.join(args)}", code="sync_failed") from exc


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, text=True).strip()


def mac_host(root):
    p = subprocess.run(["git", "config", "--local", "--get", "nt01.macHost"], cwd=root, capture_output=True, text=True)
    host = p.stdout.strip()
    if host and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9@.-]*", host):
        raise KitError("Invalid nt01.macHost", code="invalid_host")
    return host


def pin_layers(root, baseline):
    return {layer: verify_manifest(root, ref, layer) for layer, ref in baseline["layers"].items()}


def publish(root, lane_id=None):
    host = mac_host(root)
    if not host:
        raise KitError("Configure nt01.macHost on the Ubuntu publisher", code="missing_host")
    with (root / ".nt01-promote.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if git(root, "branch", "--show-current") != "main" or git(root, "status", "--porcelain"):
            raise KitError("Publisher requires a clean main checkout", code="dirty_main")
        head = git(root, "rev-parse", "main")
        ref = "refs/heads/main"
        run(["git", "push", "origin", f"{head}:{ref}"], root)
        ssh = ["ssh", "-o", "BatchMode=yes", host]
        def remote(*args):
            run(ssh + [shlex.join(args)], root)
        remote("git", "-C", MAC_ROOT, "fetch", "origin", "main")
        remote("git", "-C", MAC_ROOT, "merge", "--ff-only", head)
        baseline = load_json(root / "baselines/desktop-common.json")
        selected = pin_layers(root, baseline)
        if selected != baseline.get("release_manifests"):
            raise KitError("Published manifests do not match the Git baseline lock", code="manifest_mismatch")
        def sync_objects(manifests):
            hashes = {b["sha256"] for m in manifests.values() for b in m["blobs"].values()}
            query = run(ssh + [shlex.join(["python3", MAC_ROOT + "/bin/nt01-mac-checkout", "missing"])],
                        root, input="\n".join(sorted(hashes)) + "\n", text=True, stdout=subprocess.PIPE)
            missing = set(query.stdout.splitlines())
            if not missing <= hashes:
                raise KitError("Unexpected digest returned by Mac", code="invalid_blob")
            if missing:
                paths = [f"blobs/sha256/{h[:2]}/{h}" for h in sorted(missing)]
                run(["rsync", "-a", "--checksum", "--files-from=-", str(root / "store") + "/",
                     host + ":" + MAC_ROOT + "/.cache/release-store/"], root,
                    input="\n".join(paths) + "\n", text=True)
            return len(missing)

        remote("mkdir", "-p", MAC_ROOT + "/.cache/release-store")
        transferred = sync_objects(selected)
        remote("python3", MAC_ROOT + "/bin/nt01-mac-checkout", "release", head)
        res = {"main_commit": head, "revision": baseline["revision"], "mac": host, "blobs_sent": transferred}
        if lane_id:
            from .lane import LANE_ID_RE
            if not LANE_ID_RE.fullmatch(lane_id):
                raise KitError("Invalid lane id", code="invalid_id")
            meta = load_json(root / "lanes" / lane_id / "lane.json")
            if not meta.get("worktree") or not meta.get("git_branch"):
                raise KitError("Lane has no Git worktree", code="no_worktree")
            work = root / "lanes" / lane_id / meta["worktree"]
            branch = meta["git_branch"]
            if git(work, "branch", "--show-current") != branch or git(work, "status", "--porcelain"):
                raise KitError("Commit lane changes before synchronizing", code="dirty_lane")
            commit = git(work, "rev-parse", "HEAD")
            target = "refs/heads/" + branch
            run(["git", "push", "-u", "origin", f"{branch}:{target}"], work)
            from .params import apply_override
            import tomllib
            params = root / "lanes" / lane_id / "params.override.toml"
            effective, _ = apply_override(meta["base_boot_args"], tomllib.loads(params.read_text()))
            refs = {**meta["base_layers"], **meta["layer_overrides"]}
            manifests = {k: verify_manifest(root, v, k) for k, v in refs.items()}
            spec = {"source_commit": commit, "base_revision": meta["base_revision"],
                    "base_commit": meta["base_git_commit"], "boot_args": effective, "manifests": manifests}
            raw = json.dumps(spec, sort_keys=True, indent=2).encode()
            key = hashlib.sha256(raw).hexdigest()
            with tempfile.TemporaryDirectory() as td:
                path = Path(td) / (key + ".json")
                path.write_bytes(raw)
                run(["rsync", "-a", str(path), host + ":" + MAC_ROOT + "/.cache/"], root)
            res["blobs_sent"] += sync_objects(manifests)
            remote("python3", MAC_ROOT + "/bin/nt01-mac-checkout", "lane", lane_id, commit,
                   str(meta["base_revision"]), meta["base_baseline"], key)
            res.update(lane_id=lane_id, lane_commit=commit)
        return res

