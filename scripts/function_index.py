"""Pack an IDASQL SELECT addr,size FROM funcs JSON response for this build."""

import gzip
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "progress/functions.gz"
SHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
BASE = 0x140000000
TEXT = (0x1000, 0x5F40A00)


def main(source):
    raw = json.loads(Path(source).read_bytes())
    result = raw["results"][0]
    if (
        not raw["success"]
        or not result["success"]
        or result["columns"] != ["addr", "size"]
    ):
        raise ValueError("Expected a complete IDASQL addr,size export")
    rows = sorted((int(a) - BASE, int(size)) for a, size in result["rows"])
    if len(rows) != result["row_count"] or len(rows) != 436336:
        raise ValueError("Unexpected function count for this IDA snapshot")
    lines = [f"# sha256={SHA256} text={TEXT[0]:x}-{TEXT[1]:x} count={len(rows)}\n"]
    prev = 0
    for rva, size in rows:
        if not (TEXT[0] <= rva < TEXT[1] and prev < rva and size > 0):
            raise ValueError(f"Invalid function at {rva:#x}")
        lines.append(f"{rva - prev:x} {size:x}\n")
        prev = rva
    with gzip.GzipFile(OUT, "wb", mtime=0) as out:
        out.write("".join(lines).encode("ascii"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python scripts/function_index.py sizes.json")
    main(sys.argv[1])
