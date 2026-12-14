import csv
import io
import json

from .inventory import is_identified

COLUMNS = ["ip", "mac", "name", "vendor", "model", "article", "firmware", "serial", "protocols"]


def to_json(records) -> str:
    return json.dumps(records, indent=2, ensure_ascii=False)


def to_csv(records) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLUMNS + ["gaps", "findings"])
    for r in records:
        w.writerow([", ".join(r[c]) if isinstance(r.get(c), list) else (r.get(c) or "") for c in COLUMNS]
                   + ["; ".join(r["gaps"]), "; ".join(r["findings"])])
    return buf.getvalue()


def to_markdown(records) -> str:
    ok = sum(is_identified(r) for r in records)
    lines = [f"**{len(records)} devices found, {ok} fully identified (vendor, model and firmware), "
             f"{len(records) - ok} with gaps.**", "",
             "| IP | MAC | Name | Vendor | Model | Article | Firmware | Protocols |",
             "|---|---|---|---|---|---|---|---|"]
    for r in records:
        lines.append("| " + " | ".join(
            (", ".join(r[c]) if isinstance(r.get(c), list) else (r.get(c) or "–")).replace("|", "/")
            for c in ["ip", "mac", "name", "vendor", "model", "article", "firmware", "protocols"]) + " |")
    gaps = [r for r in records if r["gaps"]]
    if gaps:
        lines += ["", "**Gaps** (why a device is not fully identified):", ""]
        for r in gaps:
            lines.append(f"- {r['ip'] or r['mac']}: " + "; ".join(r["gaps"]))
    finds = [r for r in records if r["findings"]]
    if finds:
        lines += ["", "**Findings:**", ""]
        for r in finds:
            lines.append(f"- {r['ip'] or r['mac']}: " + "; ".join(r["findings"]))
    return "\n".join(lines) + "\n"
