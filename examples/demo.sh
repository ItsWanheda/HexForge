#!/usr/bin/env bash
set -euo pipefail

if ! command -v hexforge >/dev/null 2>&1; then
  echo "HexForge is not installed or is not on PATH." >&2
  echo "Build it with: cargo build --release" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "This demo requires Python 3 to generate a deterministic PNG fixture." >&2
  exit 1
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
sample="$tmp_dir/sample.png"

python3 - "$sample" <<'PY'
import binascii
import struct
import sys
import zlib
from pathlib import Path

def chunk(kind: bytes, data: bytes) -> bytes:
    checksum = binascii.crc32(kind + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", checksum)

width, height = 640, 480
row = b"\x00" + (b"\x20\x48\x70\xFF" * width)
pixels = row * height
png = (
    b"\x89PNG\r\n\x1a\n"
    + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
    + chunk(b"IDAT", zlib.compress(pixels, level=9))
    + chunk(b"IEND", b"")
)
Path(sys.argv[1]).write_bytes(png)
PY

echo "== Header and byte inspection =="
hexforge inspect "$sample" --length 32 --format all

echo
echo "== Structure recognition =="
hexforge structure "$sample"

echo
echo "== Machine-readable statistics =="
hexforge stats "$sample" --json

echo
echo "== Streaming checksums =="
hexforge checksum "$sample"
