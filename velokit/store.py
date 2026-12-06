"""Read-only content-addressed artifact store (L1 firmware, L2 kernel, L3 adt)."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from . import (
    KitError,
    atomic_write_bytes,
    atomic_write_json,
    load_json,
    now_iso,
    sha256_bytes,
    sha256_file,
)
from .adt import inspect_adt_bytes

VALID_LAYERS = ("firmware", "kernel", "adt")
MANIFEST_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,95}$")

FIRMWARE_FILES = (
    "SILICIUM_UEFI.fd",
    "DarwinBoot.efi",
    "FVMAIN_COMPACT.Fv.map",
    "Nt01ProbeBds.efi",
)
KERNEL_FILES = (
    "kernel.macho",
    "kernel.macho.trustcache",
    "kernel.macho.vroot",
    "kernel.macho.initrd",
    "kernel.macho.gpuaddon",
)


def normalize_ref(ref: str, expected_layer: str | None = None) -> tuple[str, str]:
    """Normalize 'manifest:layer/id' or 'layer/id' -> (layer, manifest_id)."""
    raw = ref[len("manifest:"):] if ref.startswith("manifest:") else ref
    if "/" not in raw:
        raise KitError(f"Manifest reference must be <layer>/<id>, got {ref!r}", code="invalid_ref")
    layer, mid = raw.split("/", 1)
    if layer not in VALID_LAYERS:
        raise KitError(f"Unknown layer {layer!r} in ref {ref!r}", code="invalid_layer")
    if expected_layer and layer != expected_layer:
        raise KitError(
            f"Expected layer {expected_layer!r}, got {layer!r} in ref {ref!r}",
            code="layer_mismatch",
        )
    if not MANIFEST_ID_RE.match(mid):
        raise KitError(f"Invalid manifest id {mid!r}", code="invalid_id")
    return layer, mid


def format_ref(layer: str, mid: str) -> str:
    return f"manifest:{layer}/{mid}"


def blob_path(root: Path, digest: str) -> Path:
    return root / "store" / "blobs" / "sha256" / digest[:2] / digest


def manifest_path(root: Path, layer: str, mid: str) -> Path:
    return root / "store" / "manifests" / layer / f"{mid}.json"


def put_blob_bytes(root: Path, data: bytes) -> dict[str, Any]:
    digest = sha256_bytes(data)
    dst = blob_path(root, digest)
    if not dst.exists():
        atomic_write_bytes(dst, data, mode=0o444)
    return {"sha256": digest, "size": len(data)}


def put_blob_file(root: Path, src: Path) -> dict[str, Any]:
    if not src.is_file():
        raise KitError(f"Blob source file not found: {src}", code="not_found")
    digest = sha256_file(src)
    size = src.stat().st_size
    dst = blob_path(root, digest)
    if not dst.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_name(f".{digest}.tmp")
        try:
            shutil.copyfile(src, tmp)
            tmp.chmod(0o444)
            tmp.replace(dst)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    return {"sha256": digest, "size": size}


def ingest_files(
    root: Path,
    layer: str,
    manifest_id: str,
    files: dict[str, Path],
    *,
    capabilities: dict[str, Any] | None = None,
    source_commit: str | None = None,
    xnu_commit: str | None = None,
    builder: str | None = None,
    notes: str = "",
) -> dict[str, Any]:
    """Store immutable blobs + write verifiable layer manifest."""
    if layer not in VALID_LAYERS:
        raise KitError(f"Unsupported layer: {layer}", code="invalid_layer")
    if not MANIFEST_ID_RE.match(manifest_id):
        raise KitError(f"Invalid manifest id: {manifest_id!r}", code="invalid_id")

    mpath = manifest_path(root, layer, manifest_id)
    if mpath.exists():
        raise KitError(
            f"Manifest already exists (manifests are immutable): {layer}/{manifest_id}",
            code="already_exists",
        )

    blobs: dict[str, dict[str, Any]] = {}
    for name, src in sorted(files.items()):
        blobs[name] = put_blob_file(root, src)

    caps = dict(capabilities or {})
    if layer == "adt":
        if "kernel.macho.adt" not in files:
            raise KitError("ADT layer requires 'kernel.macho.adt'", code="missing_file")
        parsed = inspect_adt_bytes(files["kernel.macho.adt"].read_bytes())
        caps.update(parsed)

    manifest = {
        "schema_version": 1,
        "layer": layer,
        "id": manifest_id,
        "ref": format_ref(layer, manifest_id),
        "created_at": now_iso(),
        "source_commit": source_commit or "unknown",
        "builder": builder or "manual-ingest",
        "capabilities": caps,
        "blobs": blobs,
        "notes": notes,
    }
    if xnu_commit:
        manifest["xnu_commit"] = xnu_commit
    atomic_write_json(mpath, manifest)
    return manifest


def _mtype_bytes(fat_img: Path, fat_path: str) -> bytes:
    proc = subprocess.run(
        ["mtype", "-i", str(fat_img), fat_path],
        capture_output=True,
    )
    if proc.returncode != 0:
        raise KitError(
            f"Failed to read {fat_path} from {fat_img}: {proc.stderr.decode('utf-8', 'ignore').strip()}",
            code="fat_read_error",
        )
    return proc.stdout


def _ingest_bytes_map(
    root: Path,
    layer: str,
    manifest_id: str,
    data_map: dict[str, bytes],
    *,
    capabilities: dict[str, Any] | None = None,
    source_commit: str | None = None,
    xnu_commit: str | None = None,
    builder: str | None = None,
    notes: str = "",
) -> dict[str, Any]:
    if layer not in VALID_LAYERS:
        raise KitError(f"Unsupported layer: {layer}", code="invalid_layer")
    if not MANIFEST_ID_RE.match(manifest_id):
        raise KitError(f"Invalid manifest id: {manifest_id!r}", code="invalid_id")
    mpath = manifest_path(root, layer, manifest_id)
    if mpath.exists():
        raise KitError(
            f"Manifest already exists (manifests are immutable): {layer}/{manifest_id}",
            code="already_exists",
        )
    blobs = {name: put_blob_bytes(root, payload) for name, payload in sorted(data_map.items())}
    caps = dict(capabilities or {})
    if layer == "adt":
        caps.update(inspect_adt_bytes(data_map["kernel.macho.adt"]))
    manifest = {
        "schema_version": 1,
        "layer": layer,
        "id": manifest_id,
        "ref": format_ref(layer, manifest_id),
        "created_at": now_iso(),
        "source_commit": source_commit or "unknown",
        "builder": builder or "manual-ingest",
        "capabilities": caps,
        "blobs": blobs,
        "notes": notes,
    }
    if xnu_commit:
        manifest["xnu_commit"] = xnu_commit
    atomic_write_json(mpath, manifest)
    return manifest


def ingest_from_fat(
    root: Path,
    layer: str,
    manifest_id: str,
    fat_img: Path,
    *,
    capabilities: dict[str, Any] | None = None,
    source_commit: str | None = None,
    xnu_commit: str | None = None,
    builder: str | None = None,
    notes: str = "",
) -> dict[str, Any]:
    """Extract kernel or adt blobs directly from an existing FAT16 payload.img."""
    if not fat_img.is_file():
        raise KitError(f"FAT image not found: {fat_img}", code="not_found")
    if layer == "adt":
        raw = _mtype_bytes(fat_img, "::/EFI/UniXNU/Payloads/kernel.macho.adt")
        return _ingest_bytes_map(
            root, layer, manifest_id, {"kernel.macho.adt": raw},
            capabilities=capabilities, source_commit=source_commit, builder=builder, notes=notes,
        )
    if layer == "kernel":
        # Inspect ADT in the same FAT if available, otherwise attempt all known payload files
        data_map: dict[str, bytes] = {}
        for name in KERNEL_FILES:
            try:
                data_map[name] = _mtype_bytes(fat_img, f"::/EFI/UniXNU/Payloads/{name}")
            except KitError:
                if name == "kernel.macho":
                    raise
        return _ingest_bytes_map(
            root, layer, manifest_id, data_map,
            capabilities=capabilities, source_commit=source_commit, xnu_commit=xnu_commit,
            builder=builder, notes=notes,
        )
    raise KitError("--from-fat is supported only for 'kernel' and 'adt' layers", code="invalid_layer")


def load_manifest(root: Path, ref: str, expected_layer: str | None = None) -> dict[str, Any]:
    layer, mid = normalize_ref(ref, expected_layer)
    return load_json(manifest_path(root, layer, mid))


def verify_manifest(root: Path, ref: str, expected_layer: str | None = None) -> dict[str, Any]:
    manifest = load_manifest(root, ref, expected_layer)
    blobs = manifest.get("blobs", {})
    if not blobs:
        raise KitError(f"Manifest {ref} contains no blobs", code="corrupt_manifest")
    for name, info in blobs.items():
        bpath = blob_path(root, info["sha256"])
        if not bpath.is_file():
            raise KitError(f"Missing blob {name} ({info['sha256']}) for {ref}", code="missing_blob")
        actual = sha256_file(bpath)
        if actual != info["sha256"]:
            raise KitError(
                f"Corrupt blob {name} for {ref}: expected {info['sha256']}, got {actual}",
                code="corrupt_blob",
            )
    return manifest


def materialize_blobs(root: Path, manifest: dict[str, Any], dest_dir: Path) -> dict[str, Path]:
    """Copy verified blobs from store into dest_dir preserving logical filenames."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    out: dict[str, Path] = {}
    for name, info in manifest["blobs"].items():
        src = blob_path(root, info["sha256"])
        if not src.is_file() or sha256_file(src) != info["sha256"]:
            raise KitError(f"Blob integrity check failed for {name}", code="corrupt_blob")
        dst = dest_dir / name
        shutil.copyfile(src, dst)
        out[name] = dst
    return out
