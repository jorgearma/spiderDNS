import csv
import json
import os
from datetime import datetime
from core.result import ReconResult


def _timestamp() -> str:
    return datetime.utcnow().strftime("%Y%m%d_%H%M%S")


def export_json(merged: dict[str, dict], target: str, out_dir: str = "output") -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"{target}_{_timestamp()}.json")
    payload = {
        "target":    target,
        "generated": datetime.utcnow().isoformat(),
        "hosts":     [
            {
                "host":         e["host"],
                "sources":      e["sources"],
                "ips":          sorted(e["ips"]),
                "record_types": sorted(e["record_types"]),
                "metadata":     e["metadata"],
            }
            for e in sorted(merged.values(), key=lambda x: x["host"])
        ],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return path


def export_csv(merged: dict[str, dict], target: str, out_dir: str = "output") -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"{target}_{_timestamp()}.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["host", "sources", "ips", "record_types"])
        for e in sorted(merged.values(), key=lambda x: x["host"]):
            writer.writerow([
                e["host"],
                "|".join(e["sources"]),
                "|".join(sorted(e["ips"])),
                "|".join(sorted(e["record_types"])),
            ])
    return path
