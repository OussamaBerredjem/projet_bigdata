"""04b_dump_scanners.py - exporte la collection scanners_result (produite par scanners.js)
dans reports/mongo_queries/scanners.json, au meme format que 04_mongo_queries.py.

usage:
  python 04b_dump_scanners.py --seconds 3600
(--seconds = duree approximative du run de scanners.js, en secondes)
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

DESC = "top 10 des IP sources qui contactent le plus de destinations differentes (scan?)"
PIPELINE = [
    {"$group": {"_id": {"s": "$id_orig_h", "d": "$id_resp_h"}, "flows": {"$sum": 1}}},
    {"$group": {"_id": "$_id.s", "distinct_targets": {"$sum": 1}, "flows": {"$sum": "$flows"}}},
    {"$sort": {"distinct_targets": -1}}, {"$limit": 10},
]

ap = argparse.ArgumentParser()
ap.add_argument("--seconds", type=float, default=None)
ap.add_argument("--out-dir", default=str(config.REPORTS_DIR / "mongo_queries"))
args = ap.parse_args()

db = config.get_db()
result = list(db["scanners_result"].find().sort("distinct_targets", -1))
if not result:
    raise SystemExit("scanners_result is empty: run scanners.js first")

out = Path(args.out_dir)
out.mkdir(parents=True, exist_ok=True)
(out / "scanners.json").write_text(
    json.dumps({"query": "scanners", "description": DESC, "seconds": args.seconds,
                "pipeline": PIPELINE, "result": result,
                "note": "executee via scanners.js dans le conteneur ($out scanners_result)"},
               indent=2, default=str, ensure_ascii=False), encoding="utf-8")
(out / "scanners.error.txt").unlink(missing_ok=True)

summary = {}
for f in sorted(out.glob("*.json")):
    if f.name == "_summary.json":
        continue
    try:
        summary[f.stem] = json.loads(f.read_text(encoding="utf-8"))["seconds"]
    except Exception:
        pass
(out / "_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(f"saved {out / 'scanners.json'} ({len(result)} rows)")
