"""Build the README thumbnail, statistics and standalone GitHub Pages site."""

import base64
import csv
import gzip
import json
import re
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path

from naming import classify

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
# The TSV reader is shared with the importers.
sys.path.append(str(REPO / "scripts"))
from names_tsv import read_names  # noqa: E402

OUT = HERE
SITE = REPO / "_site"
URL = "https://shrddr.github.io/xbox_names/"
COLORS = [
    "#34383f",
    "#494e55",
    "#3d4249",
    "#545960",
    "#28c875",
    "#54e88d",
    "#21ad61",
    "#39d580",
    "#ffcc31",
    "#ffe274",
    "#f4ac21",
    "#ffd852",
]

NON_CLASS_PREFIXES = {
    "ScriptNative",
    "ScriptCommand",
    "call",
    "get",
    "set",
    "return",
    "store",
    "load",
    "zero",
    "test",
    "add",
    "sub",
    "is",
    "copy",
    "init",
    "free",
    "alloc",
    "mem",
    "thunk",
    "j",
    "nullsub",
    "noop",
    "jump",
    "tail",
}


CLASS_PREFIX = re.compile(r"([A-Za-z][A-Za-z0-9]*(?:__[A-Za-z0-9]+)*)_(?!_)")


def prefix(name):
    """Keep nested classes together up to the first single underscore."""
    match = CLASS_PREFIX.match(name)
    if match and match[1].partition("__")[0] not in NON_CLASS_PREFIXES:
        return match[1]
    return None


def read_index():
    with gzip.open(OUT / "functions.gz", "rt") as source:
        meta = dict(item.split("=") for item in next(source).split()[1:])
        sizes = {}
        rva = 0
        for line in source:
            delta, size = (int(value, 16) for value in line.split())
            if min(delta, size) <= 0:
                raise ValueError("Invalid index entry")
            rva += delta
            sizes[rva] = size
    if len(sizes) != int(meta["count"]):
        raise ValueError("Incomplete index")
    return sizes, meta


def thumbnail(sizes, named, partial, width=1024):
    """Sample each Hilbert pixel at its midpoint in cumulative function bytes."""
    total = sum(sizes.values())
    pixels = bytearray(width * width)
    funcs = enumerate(sizes.items())
    i, (rva, end) = next(funcs)
    scale = width * width * 2

    def visit(x, y, ax, ay, bx, by, distance, side):
        nonlocal i, rva, end
        if side == 1:
            while end * scale <= (distance * 2 + 1) * total:
                i, (rva, size) = next(funcs)
                end += size
            state = 2 if rva in partial else 1 if rva in named else 0
            col = x + min(0, ax + bx)
            row = y + min(0, ay + by)
            pixels[row * width + col] = state * 4 + i % 4
            return
        ax, ay, bx, by, side = ax // 2, ay // 2, bx // 2, by // 2, side // 2
        n = side * side
        visit(x, y, bx, by, ax, ay, distance, side)
        visit(x + ax, y + ay, ax, ay, bx, by, distance + n, side)
        visit(x + ax + bx, y + ay + by, ax, ay, bx, by, distance + 2 * n, side)
        visit(
            x + ax + 2 * bx, y + ay + 2 * by, -bx, -by, -ax, -ay, distance + 3 * n, side
        )

    visit(0, 0, 0, width, width, 0, 0, width)

    # Embed a palette PNG to keep the SVG small enough for GitHub's README renderer.
    def chunk(kind, body):
        return (
            struct.pack(">I", len(body))
            + kind
            + body
            + struct.pack(">I", zlib.crc32(kind + body))
        )

    raw = b"".join(b"\0" + pixels[j : j + width] for j in range(0, len(pixels), width))
    palette = bytes.fromhex("".join(c[1:] for c in COLORS))
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, width, 8, 3, 0, 0, 0))
        + chunk(b"PLTE", palette)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{width}" viewBox="0 0 {width} {width}">\n'
        "<title>Function naming progress in Hilbert RVA order</title>\n"
        f'<image width="{width}" height="{width}" href="data:image/png;base64,{base64.b64encode(png).decode()}"/>\n</svg>\n'
    )


def write(path, content):
    path.write_text(content, encoding="utf-8", newline="\n")


def main():
    sizes, meta = read_index()
    lo, hi = (int(v, 16) for v in meta["text"].split("-"))
    names = read_names(REPO / "names.tsv")
    named = {a: names[a] for a in sizes if a in names}
    partial = {}
    data_names = sum(not lo <= a < hi for a in names)
    unmatched = len(names) - data_names - len(named)
    with (OUT / "classifications.tsv").open("w", encoding="utf-8", newline="") as file:
        w = csv.writer(file, delimiter="\t", lineterminator="\n")
        w.writerow(["rva", "name", "kind", "status", "reason", "bytes"])
        for a, name in sorted(names.items()):
            flag, reason = classify(name)
            kind = (
                "function"
                if a in sizes
                else "unmatched code"
                if lo <= a < hi
                else "data"
            )
            w.writerow(
                [
                    hex(a),
                    name,
                    kind,
                    "partial" if flag else "full",
                    reason,
                    sizes.get(a, ""),
                ]
            )
            if flag and a in sizes:
                partial[a] = reason
    total = sum(sizes.values())
    done = sum(sizes[a] for a in named)
    yellow = sum(sizes[a] for a in partial)
    full = len(named) - len(partial)
    classes = Counter(p for name in named.values() if (p := prefix(name))).most_common(
        15
    )
    stats = dict(
        executable={"sha256": meta["sha256"]},
        functions=len(sizes),
        named=len(named),
        percent=round(100 * len(named) / len(sizes), 3),
        fully_named=full,
        partially_named=len(partial),
        function_bytes=total,
        fully_named_bytes=done - yellow,
        partially_named_bytes=yellow,
        named_data=data_names,
        unmatched_code=unmatched,
        classes=dict(classes),
    )
    write(OUT / "progress.json", json.dumps(stats, indent=2) + "\n")
    write(OUT / "progress.svg", thumbnail(sizes, named, partial))
    data = []
    prev = 0
    for a, b in sizes.items():
        data.extend((a - prev, b))
        prev = a
    legend = " &nbsp; ".join(
        f'<i style="background:{color}"></i>{label} {count:,}'
        for color, label, count in [
            (COLORS[7], "Full", full),
            (COLORS[8], "Partial", len(partial)),
            (COLORS[3], "Unnamed", len(sizes) - len(named)),
        ]
    )
    values = {
        "SUMMARY": f"{(done - yellow) / total:.2%} fully named · {yellow / total:.2%} partially named",
        "DETAILS": f"By function size · {done:,} / {total:,} bytes with names ({done / total:.2%})",
        "LEGEND": legend,
    }
    for key, value in [
        ("DATA_ARRAY", data),
        ("NAME_MAP", named),
        ("PARTIAL_MAP", partial),
        ("COLOR_ARRAY", COLORS),
        ("CLASS_PATTERN", CLASS_PREFIX.pattern),
        ("NON_CLASSES", sorted(NON_CLASS_PREFIXES)),
    ]:
        values[key] = json.dumps(value, separators=(",", ":")).replace("<", "\\u003c")
    html = (HERE / "progress.html").read_text(encoding="utf8")
    SITE.mkdir(exist_ok=True)
    write(SITE / "index.html", re.sub("|".join(values), lambda m: values[m[0]], html))

    table = "\n".join(f"| `{name}` | {count} |" for name, count in classes)
    section = f"""<!-- progress:start (generated by progress/progress.py, do not edit) -->
## Progress

**{len(named):,} / {len(sizes):,} functions named ({len(named) / len(sizes):.2%})**, covering **{done / total:.2%}** of function bytes.

🟢 {full:,} fully named · 🟡 {len(partial):,} partially named · ⚪ {len(sizes) - len(named):,} unnamed

[![Hilbert map of function sizes in RVA order]({OUT.name}/progress.svg)]({URL})

<details><summary>Most named classes</summary>

| Class | Functions |
| --- | --- |
{table}

</details>
<!-- progress:end -->"""
    path = REPO / "README.md"
    readme = path.read_text(encoding="utf-8")
    updated, n = re.subn(
        r"<!-- progress:start.*?<!-- progress:end -->",
        lambda _: section,
        readme,
        flags=re.S,
    )
    if n != 1:
        raise ValueError("Expected one progress section")
    write(path, updated)
    print(values["SUMMARY"], values["DETAILS"])


if __name__ == "__main__":
    main()
