#!/bin/bash
set -e
IN=${1:-Nian_3.0-16.sh}
OUT=${2:-payload.bin}

python - "$IN" "$OUT" <<'PY'
import sys
import gzip

src, dst = sys.argv[1], sys.argv[2]
with open(src, 'rb') as f:
    f.seek(511)
    data = gzip.decompress(f.read())
with open(dst, 'wb') as f:
    f.write(data)
print(f"{dst}: {len(data)} bytes")
PY

sha256sum "$OUT"
