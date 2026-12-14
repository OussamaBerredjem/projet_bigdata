"""04_mongo_queries.py - requêtes d'agregation MongoDB sur la collection flows.

usage:
  python 04_mongo_queries.py              # execute toutes les requêtes
  python 04_mongo_queries.py --list       # liste les requêtes
  python 04_mongo_queries.py --query top_talkers --limit 20
  python 04_mongo_queries.py --resume     # saute les requetes deja terminees (reprise apres arret)

les résultats sont affiches et sauvés en JSON dans reports/mongo_queries/
"""
import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config


def build_queries(limit=10):
    """dictionnaire: nom -> (description, pipeline). la limite est un parametre pour les top N."""
    return {
        "label_distribution": (
            "nombre de flux par label (benign / malicious)",
            [{"$group": {"_id": "$label", "flows": {"$sum": 1}}},
             {"$sort": {"flows": -1}}]),
        "detailed_label_distribution": (
            "nombre de flux par detailed_label (type d'attaque)",
            [{"$group": {"_id": "$detailed_label", "flows": {"$sum": 1}}},
             {"$sort": {"flows": -1}}]),
        "scenario_summary": (
            "resume par scenario: flux, part de malicious, duree moyenne",
            [{"$group": {"_id": "$scenario", "flows": {"$sum": 1},
                         "malicious": {"$sum": "$is_malicious"},
                         "avg_duration": {"$avg": "$duration"},
                         "total_bytes": {"$sum": "$total_bytes"}}},
             {"$addFields": {"malicious_ratio": {"$round": [{"$divide": ["$malicious", "$flows"]}, 4]},
                             "avg_duration": {"$round": ["$avg_duration", 4]}}},
             {"$sort": {"_id": 1}}]),
        "top_talkers": (
            f"top {limit} des IP sources qui envoient le plus de flux",
            [{"$group": {"_id": "$id_orig_h", "flows": {"$sum": 1},
                         "bytes": {"$sum": "$total_bytes"},
                         "malicious": {"$sum": "$is_malicious"}}},
             {"$sort": {"flows": -1}}, {"$limit": limit}]),
        "top_malicious_targets": (
            f"top {limit} des destinations (IP) les plus contactees par des flux malicious",
            [{"$match": {"label": "Malicious"}},
             {"$group": {"_id": "$id_resp_h", "flows": {"$sum": 1}, "sources": {"$addToSet": "$id_orig_h"}}},
             {"$project": {"flows": 1, "distinct_sources": {"$size": "$sources"}}},
             {"$sort": {"flows": -1}}, {"$limit": limit}]),
        "top_malicious_ports": (
            f"top {limit} des ports destination utilisés par les flux malicious",
            [{"$match": {"label": "Malicious"}},
             {"$group": {"_id": "$id_resp_p", "flows": {"$sum": 1}}},
             {"$sort": {"flows": -1}}, {"$limit": limit}]),
        "proto_by_label": (
            "protocole x label",
            [{"$group": {"_id": {"proto": "$proto", "label": "$label"}, "flows": {"$sum": 1},
                         "avg_bytes": {"$avg": "$total_bytes"}}},
             {"$sort": {"flows": -1}}]),
        "conn_state_by_label": (
            "etat de connexion Zeek x label (S0 = pas de reponse, typique des scans)",
            [{"$group": {"_id": {"conn_state": "$conn_state", "label": "$label"}, "flows": {"$sum": 1}}},
             {"$sort": {"flows": -1}}, {"$limit": 30}]),
        "flows_per_hour": (
            "nombre de flux par heure et par label (série temporelle)",
            [{"$group": {"_id": {"hour": {"$dateToString": {"format": "%Y-%m-%d %H:00", "date": "$ts_dt"}},
                                 "label": "$label"},
                         "flows": {"$sum": 1}}},
             {"$sort": {"_id.hour": 1}}, {"$limit": 500}]),
        "scanners": (
            f"top {limit} des IP sources qui contactent le plus de destinations differentes (scan?)",
            [{"$group": {"_id": {"s": "$id_orig_h", "d": "$id_resp_h"}, "flows": {"$sum": 1}}},
            {"$group": {"_id": "$_id.s", "distinct_targets": {"$sum": 1}, "flows": {"$sum": "$flows"}}},
            {"$sort": {"distinct_targets": -1}}, {"$limit": limit}]),
    }


def run_query(coll, name, description, pipeline):
    t0 = time.time()
    result = list(coll.aggregate(pipeline, allowDiskUse=True))
    return result, round(time.time() - t0, 4)


def print_result(name, description, result, seconds, max_lines=10):
    print(f"\n== {name}: {description}  ({seconds}s, {len(result)} rows)")
    for row in result[:max_lines]:
        print("  ", row)
    if len(result) > max_lines:
        print(f"   ... ({len(result) - max_lines} more rows in the json file)")


def main():
    ap = argparse.ArgumentParser(description="Requêtes MongoDB (aggregation)")
    ap.add_argument("--query", default=None, help="nom d'une seule requête")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--limit", type=int, default=10, help="N pour les top N")
    ap.add_argument("--resume", action="store_true",
                    help="saute les requetes dont le fichier JSON existe deja")
    ap.add_argument("--out-dir", default=str(config.REPORTS_DIR / "mongo_queries"))
    args = ap.parse_args()

    queries = build_queries(args.limit)
    if args.list:
        for n, (d, _) in queries.items():
            print(f"{n:30s} {d}")
        return
    if args.query and args.query not in queries:
        print(f"ERROR: unknown query '{args.query}'. Use --list.")
        sys.exit(1)

    try:
        db = config.get_db()
        db.command("ping")
    except Exception as e:
        print(f"ERROR: cannot connect to MongoDB: {e}")
        sys.exit(1)

    coll = db[config.COLL_FLOWS]
    if coll.estimated_document_count() == 0:
        print("ERROR: collection flows is empty. Run 03_mongo_load.py first.")
        sys.exit(1)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    selected = {args.query: queries[args.query]} if args.query else queries
    failed = []
    for name, (desc, pipeline) in selected.items():
        target = out_dir / f"{name}.json"
        if args.resume and target.exists():
            print(f"- {name}: already done, skipped", flush=True)
            continue
        print(f"[{datetime.now():%H:%M:%S}] running {name} ...", flush=True)
        try:
            result, sec = run_query(coll, name, desc, pipeline)
        except Exception as e:                      # une requete en erreur ne bloque pas les suivantes
            print(f"  FAILED {name}: {e}", flush=True)
            failed.append(name)
            (out_dir / f"{name}.error.txt").write_text(str(e), encoding="utf-8")
            continue
        print_result(name, desc, result, sec)
        # ecriture immediate: le resultat est sur disque des que la requete est finie
        target.write_text(
            json.dumps({"query": name, "description": desc, "seconds": sec, "pipeline": pipeline, "result": result},
                       indent=2, default=str, ensure_ascii=False), encoding="utf-8")
        (out_dir / f"{name}.error.txt").unlink(missing_ok=True)
        print(f"  saved {target}", flush=True)

    # resume des temps de toutes les requetes terminees
    summary = {}
    for f in sorted(out_dir.glob("*.json")):
        if f.name == "_summary.json":
            continue
        try:
            summary[f.stem] = json.loads(f.read_text(encoding="utf-8"))["seconds"]
        except Exception:
            pass
    (out_dir / "_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nresults saved in {out_dir}")
    if failed:
        print(f"FAILED queries: {', '.join(failed)}  (relancer avec --resume --query NOM apres correction)")
        sys.exit(1)


if __name__ == "__main__":
    main()
