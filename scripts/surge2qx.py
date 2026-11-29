"""Convert a Surge rule list to a Quantumult X filter list.

Usage: python3 scripts/surge2qx.py SRC DST POLICY [MIN_RULES]

Drops no-resolve (QX has no such option) and trailing // comments.
Rule types QX filters cannot express are skipped and reported.
Exits without writing DST if fewer than MIN_RULES rules come out,
so a broken download never replaces a good list.
"""
import sys
import pathlib

MAP = {
    "DOMAIN": "host",
    "DOMAIN-SUFFIX": "host-suffix",
    "DOMAIN-KEYWORD": "host-keyword",
    "IP-CIDR": "ip-cidr",
    "IP-CIDR6": "ip6-cidr",
    "USER-AGENT": "user-agent",
}


def main():
    src, dst, policy = sys.argv[1], sys.argv[2], sys.argv[3]
    min_rules = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    out, skipped, count = [], [], 0
    for line in pathlib.Path(src).read_text(encoding="utf-8").splitlines():
        s = line.split("//", 1)[0].strip()
        if not s:
            continue
        if s.startswith("#") or s.startswith(";"):
            out.append(s)
            continue
        parts = [p.strip() for p in s.split(",")]
        typ = parts[0].upper()
        if typ not in MAP or len(parts) < 2:
            skipped.append(s)
            continue
        out.append(f"{MAP[typ]}, {parts[1]}, {policy}")
        count += 1
    if count < min_rules:
        sys.exit(f"only {count} rules converted (< {min_rules}); not writing {dst}")
    header = [
        f"# 由 {pathlib.Path(src).name} 自动转换为 Quantumult X 格式，共 {count} 条",
        "# 订阅时用 force-policy 指定策略，opt-parser=false",
        "",
    ]
    pathlib.Path(dst).write_text("\n".join(header + out) + "\n", encoding="utf-8")
    print(f"{count} rules written to {dst}")
    for s in skipped:
        print(f"skipped (unsupported in QX): {s}")


if __name__ == "__main__":
    main()
