"""mongo_bench.py - benchmark MongoDB: temps de chargement + temps de requêtes avant/après index.

ce qu'on mesure (dans une collection de test flows_bench, pas la vraie collection flows):
  1. chargement SANS index
  2. creation des index apres chargement
  3. chargement AVEC les index deja crees
  4. requêtes sans index (COLLSCAN) puis avec index (IXSCAN): mediane sur plusieurs repetitions

usage:
  python benchmarks/mongo_bench.py --rows 200000 --repeats 5
sortie: reports/benchmarks/mongo_bench.csv et mongo_bench.md
"""
import argparse
import csv
import importlib.util
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pandas as pd
import pyarrow.parquet as pq

import config


def load_script(filename):
    path = ROOT / "src" / "MongoDB" / filename
    spec = importlib.util.spec_from_file_location(filename.replace(".py", "").replace(".", "_"), path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

BENCH_COLL = "flows_bench"


def load_sample(clean_dir, max_rows):
    """lit des lignes des fichiers propres (max_rows=0 -> tout)"""
    frames, total = [], 0
    for f in sorted(Path(clean_dir).glob("*.parquet")):
        df = pq.read_table(f).to_pandas()
        frames.append(df)
        total += len(df)
        if max_rows and total >= max_rows:
            break
    if not frames:
        raise SystemExit("ERROR: no clean file found. Run 02_clean.py first.")
    df = pd.concat(frames, ignore_index=True)
    return df.head(max_rows) if max_rows else df


def timed_insert(coll, records, batch_size=10_000):
    t0 = time.perf_counter()
    for i in range(0, len(records), batch_size):
        coll.insert_many(records[i:i + batch_size], ordered=False)
    return time.perf_counter() - t0


def winning_stage(explain):
    """cherche COLLSCAN ou IXSCAN dans le plan d'execution (retourne 'n/a' si on ne peut pas)"""
    text = json.dumps(explain, default=str)
    if "IXSCAN" in text:
        return "IXSCAN"
    if "COLLSCAN" in text:
        return "COLLSCAN"
    return "n/a"


def build_workload(df, coll):
    """4 requêtes avec filtre + 1 aggregation (temoin). les valeurs viennent des données"""
    top_src = df["id_orig_h"].value_counts().index[0]
    top_dst = df[df["id_orig_h"] == top_src]["id_resp_h"].value_counts().index[0]
    port = int(df[df["is_malicious"] == 1]["id_resp_p"].value_counts().index[0]) if (df["is_malicious"] == 1).any() else 80
    t_lo, t_hi = float(df["ts"].quantile(0.4)), float(df["ts"].quantile(0.6))
    return {
        "q1_count_by_src_ip": (lambda: coll.count_documents({"id_orig_h": top_src}), {"id_orig_h": top_src}),
        "q2_malicious_in_time_range": (lambda: coll.count_documents({"label": "Malicious", "ts": {"$gte": t_lo, "$lte": t_hi}}),
                                       {"label": "Malicious", "ts": {"$gte": t_lo, "$lte": t_hi}}),
        "q3_count_by_dst_port": (lambda: coll.count_documents({"id_resp_p": port}), {"id_resp_p": port}),
        "q4_pair_src_dst": (lambda: coll.count_documents({"id_orig_h": top_src, "id_resp_h": top_dst}),
                            {"id_orig_h": top_src, "id_resp_h": top_dst}),
        "q5_agg_top_talkers (temoin)": (lambda: list(coll.aggregate(
            [{"$group": {"_id": "$id_orig_h", "n": {"$sum": 1}}}, {"$sort": {"n": -1}}, {"$limit": 10}],
            allowDiskUse=True)), None),
    }


def run_workload(workload, coll, repeats, label):
    rows = []
    for name, (fn, flt) in workload.items():
        times = []
        for _ in range(repeats):
            t0 = time.perf_counter()
            fn()
            times.append(time.perf_counter() - t0)
        plan = "n/a"
        if flt is not None:
            try:
                plan = winning_stage(coll.find(flt).explain())
            except Exception:
                pass
        rows.append({"phase": label, "name": name, "median_s": round(statistics.median(times), 5),
                     "min_s": round(min(times), 5), "plan": plan})
        print(f"  [{label}] {name:32s} median {rows[-1]['median_s']:.5f}s  plan={plan}")
    return rows


def main():
    ap = argparse.ArgumentParser(description="Benchmark MongoDB")
    ap.add_argument("--rows", type=int, default=200_000, help="nombre de lignes pour le test (0 = tout)")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--clean-dir", default=str(config.CLEAN_DIR))
    ap.add_argument("--out-dir", default=str(config.REPORTS_DIR / "benchmarks"))
    ap.add_argument("--keep", action="store_true", help="ne pas effacer flows_bench a la fin")
    args = ap.parse_args()

    mongo_load = load_script("03_mongo_load.py")
    try:
        db = config.get_db()
        db.command("ping")
    except Exception as e:
        print(f"ERROR: cannot connect to MongoDB: {e}")
        sys.exit(1)

    df = load_sample(args.clean_dir, args.rows)
    records = mongo_load.to_records(df)
    n = len(records)
    print(f"benchmark on {n:,} documents, {args.repeats} repetitions")

    results = []
    coll = db[BENCH_COLL]

    # 1. chargement sans index
    coll.drop()
    t_no_idx = timed_insert(coll, records)
    results.append({"phase": "load", "name": "load_without_index", "median_s": round(t_no_idx, 3), "min_s": "", "plan": ""})
    print(f"load without index: {t_no_idx:.2f}s ({n / t_no_idx:,.0f} docs/s)")

    # 2. requêtes sans index
    workload = build_workload(df, coll)
    results += run_workload(workload, coll, args.repeats, "no_index")

    # 3. creation des index apres chargement
    t_idx = mongo_load.create_indexes(coll)
    results.append({"phase": "index", "name": "create_indexes_after_load", "median_s": t_idx, "min_s": "", "plan": ""})
    print(f"index creation: {t_idx}s")

    # 4. requêtes avec index
    results += run_workload(workload, coll, args.repeats, "with_index")

    # 5. chargement avec les index deja la (pour comparer)
    coll.drop()
    for keys, name in config.INDEXES:
        coll.create_index(keys, name=name)
    t_with_idx = timed_insert(coll, records)
    results.append({"phase": "load", "name": "load_with_indexes_already_created", "median_s": round(t_with_idx, 3), "min_s": "", "plan": ""})
    print(f"load with indexes: {t_with_idx:.2f}s ({n / t_with_idx:,.0f} docs/s)")

    if not args.keep:
        coll.drop()

    # sauvegarde csv + markdown
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "mongo_bench.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["phase", "name", "median_s", "min_s", "plan"])
        w.writeheader()
        w.writerows(results)

    by = {(r["phase"], r["name"]): r for r in results}
    md = [f"# MongoDB benchmark ({n:,} documents, {args.repeats} repetitions)", "",
          "| query | no index (s) | plan | with index (s) | plan | speedup |", "|---|---:|---|---:|---|---:|"]
    for name in workload:
        a, b = by[("no_index", name)], by[("with_index", name)]
        # pyrefly: ignore[unsupported-operation]
        sp = round(a["median_s"] / b["median_s"], 1) if b["median_s"] else "-"
        md.append(f"| {name} | {a['median_s']} | {a['plan']} | {b['median_s']} | {b['plan']} | x{sp} |")
    md += ["", "| step | seconds |", "|---|---:|"]
    for r in results:
        if r["phase"] in ("load", "index"):
            md.append(f"| {r['name']} | {r['median_s']} |")
    (out / "mongo_bench.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"saved in {out}")


if __name__ == "__main__":
    main()
