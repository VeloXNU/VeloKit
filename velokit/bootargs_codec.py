"""RFC 1951 raw-DEFLATE + Base85 boot-args codec matching Nt01BootArgsCodec.c."""
from __future__ import annotations

import struct
import zlib

from . import KitError

MAX_WIRE_BOOT_ARGS_LEN = 1023
MAX_EXPANDED_BOOT_ARGS_LEN = 4095

B85_ALPHABET = (
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    ".-:+^!/*?&<>()[]{}@%$~_"
)
_B85_REV = {ch: idx for idx, ch in enumerate(B85_ALPHABET)}

# Must stay byte-for-byte identical to NT01_BOOTARGS_DICT_V1 in Nt01BootArgsCodec.h.
BOOTARGS_DICT_V1 = (
    b"debug=0x14e uefi-watchdog=1 autoreset=180 pmgr=2 allow-root-hash-mismatch=1 "
    b"use_contiguous_hint=0 kt_fixed_zones=120 -no_slto_panic smp=1 vsync=144 "
    b"offline-legacy-unit-scale=2 gpu-addon=1 armcpu-spi-ipi=1 armcpu-self-ipi=1 "
    b"timebase-hz=24000000 native-source-storage=1 native-ufs-root=1 storage-probe=1 "
    b"vc-text=0 qcom-usb-debug=1 qcom-usb-ctl=1 -enable_kprintf_spam log=0 "
    b"data-persist=0 data-reset=0 sheng-video=0 offline-mobile-graphics-load=1 "
    b"offline-legacy-register=1 offline-legacy-phase=4 offline-legacy-gop=1 "
    b"offline-legacy-pm=1 offline-legacy-validate=1 offline-legacy-transfer=1 "
    b"offline-legacy-retire=1 io=0x8 armcpu-edge=1 nt01-gmu-start=1 vsync-fixed=1 "
    b"fb-gpu=1 offline-key-events=1 aks=1 aks-sls=3 kern.maxvnodes=65536 "
    b"native-ufs-spin-us=1000 no-lc=1 lite=1 fb-bgra=1 offline-mobile-graphics-client=1 "
    b"wallpaper-freeze=1 native-ufs-wait=1 battery=1 adsp=3 charge-auth=0 log-power=1 "
    b"usb-sdp-ma=900 nt01-gx-lvl=12 cpufreq=3 dpu-scanout=2 nt01-gpu-llcc=1 tum=d "
    b"touch=4 gpu-purge=0 metal-flow=6 nt01-wifi=1 audio=5 "
    b"nt01-wifi- nt01-bt- nt01-sensor- nt01-audio- nt01-dpu- nt01-touch- "
    b"nt01-gpu- nt01-pmgr- nt01-usb- nt01-batt- ca-triple-buffer=1 "
    b"disable-jobs=com.apple. enable-jobs=com.apple."
)


def crc16_ccitt_false(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def b85_encode(data: bytes) -> str:
    out: list[str] = []
    pos = 0
    n = len(data)
    while pos < n:
        chunk = data[pos:pos + 4]
        k = len(chunk)
        padded = chunk + b"\x00" * (4 - k)
        val = int.from_bytes(padded, "big")
        digits = []
        for _ in range(5):
            digits.append(B85_ALPHABET[val % 85])
            val //= 85
        digits.reverse()
        out.extend(digits[:k + 1])
        pos += k
    return "".join(out)


def b85_decode(text: str) -> bytes:
    if len(text) % 5 == 1:
        raise ValueError("Invalid Base85 length")
    out = bytearray()
    pos = 0
    n = len(text)
    while pos < n:
        chunk = text[pos:pos + 5]
        k = len(chunk)
        acc = 0
        for ch in chunk:
            d = _B85_REV.get(ch)
            if d is None:
                raise ValueError(f"Invalid Base85 char: {ch!r}")
            acc = acc * 85 + d
        for _ in range(5 - k):
            acc = acc * 85 + 84
        if acc > 0xFFFFFFFF:
            raise ValueError("Base85 32-bit overflow")
        out.extend(acc.to_bytes(4, "big")[:k - 1])
        pos += k
    return bytes(out)


def _deflate_raw(data: bytes, *, zdict: bytes | None) -> bytes:
    if zdict is not None:
        comp = zlib.compressobj(level=9, wbits=-15, zdict=zdict)
    else:
        comp = zlib.compressobj(level=9, wbits=-15)
    return comp.compress(data) + comp.flush()


def encode_boot_args(plain: str) -> str:
    """Compress printable ASCII boot_args into zba1:/zba0:<base85> <= 1023 chars."""
    if not plain:
        raise KitError("Rendered boot_args cannot be empty", code="invalid_boot_arg")
    for ch in plain:
        code = ord(ch)
        if code < 0x20 or code > 0x7E or ch in ('"', "\\"):
            raise KitError(f"Invalid character in boot_args: {ch!r}", code="invalid_boot_arg")
    raw = plain.encode("ascii")
    if len(raw) > MAX_EXPANDED_BOOT_ARGS_LEN:
        raise KitError(
            f"Expanded boot_args length {len(raw)} exceeds max {MAX_EXPANDED_BOOT_ARGS_LEN}",
            code="boot_args_too_long",
        )

    hdr = struct.pack("<HH", len(raw), crc16_ccitt_false(raw))
    cand0 = "zba0:" + b85_encode(hdr + _deflate_raw(raw, zdict=None))
    cand1 = "zba1:" + b85_encode(hdr + _deflate_raw(raw, zdict=BOOTARGS_DICT_V1))
    wire = cand1 if len(cand1) <= len(cand0) else cand0

    if len(wire) > MAX_WIRE_BOOT_ARGS_LEN:
        raise KitError(
            f"Compressed boot_args length {len(wire)} still exceeds wire limit {MAX_WIRE_BOOT_ARGS_LEN}",
            code="boot_args_too_long",
        )
    if decode_boot_args(wire) != plain:
        raise KitError("Internal boot_args roundtrip verification failed", code="internal_error")
    return wire


def decode_boot_args(wire: str) -> str:
    """Decode zba0:/zba1: tokens in wire command line, matching Nt01BootArgsCodec.c."""
    tokens = wire.split()
    if not any(tok.startswith(("zba0:", "zba1:")) for tok in tokens):
        return wire

    parts: list[str] = []
    for tok in tokens:
        if tok.startswith(("zba0:", "zba1:")):
            ver = tok[3]
            payload = b85_decode(tok[5:])
            if len(payload) < 5:
                raise ValueError("Truncated zba packet")
            orig_len, expected_crc = struct.unpack_from("<HH", payload, 0)
            if orig_len == 0 or orig_len > MAX_EXPANDED_BOOT_ARGS_LEN:
                raise ValueError(f"Invalid original length {orig_len}")
            comp = payload[4:]
            decomp = zlib.decompressobj(wbits=-15, zdict=BOOTARGS_DICT_V1 if ver == "1" else None)
            plain_bytes = decomp.decompress(comp) + decomp.flush()
            if not decomp.eof or decomp.unused_data:
                raise ValueError("Trailing or incomplete DEFLATE stream")
            if len(plain_bytes) != orig_len:
                raise ValueError(f"Decompressed length {len(plain_bytes)} != {orig_len}")
            if crc16_ccitt_false(plain_bytes) != expected_crc:
                raise ValueError("CRC16 mismatch")
            for b in plain_bytes:
                if b < 0x20 or b > 0x7E:
                    raise ValueError(f"Non-printable byte {b:#x}")
            parts.append(plain_bytes.decode("ascii"))
        else:
            parts.append(tok)

    joined = " ".join(parts)
    if len(joined) > MAX_EXPANDED_BOOT_ARGS_LEN:
        raise ValueError("Expanded boot_args exceeds max length")
    return joined
