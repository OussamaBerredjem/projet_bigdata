"""03_mongo_load.py - chargement des données propres dans MongoDB + création des index.

ce que fait le script:
  1. il lit data/clean/*.parquet par morceaux (batch) et fait insert_many
  2. _id = flow_id (scenario:uid) -> si on relance le script, pas de doublons (chargement idempotent)
  3. il crée les index (a la fin, c'est plus rapide que avant)
  4. il copie les rapports de provenance et de qualité dans MongoDB (collections provenance et quality_reports)

usage:
  python 03_mongo_load.py              # charge tout
  python 03_mongo_load.py --drop       # efface la collection flows avant
  python 03_mongo_load.py --batch-size 20000
  python 03_mongo_load.py --drop --sample-per-scenario 300000   # echantillon (PC avec peu de RAM)

chargement complet (325M lignes), reprise possible:
  python 03_mongo_load.py --drop --no-indexes --skip-done     # 1ere fois (ensuite sans --drop)
  python 03_mongo_load.py --skip-done --no-indexes            # reprise apres un arret: saute les captures finies
  python 03_mongo_load.py --indexes-only                      # a la fin: crée les index
  --only NOM_CAPTURE   pour charger une seule capture

--sample-per-scenario N: au maximum N lignes par capture, prises regulierement (1 ligne sur k)
sur toute la capture, donc l'echantillon couvre toute la periode et les deux classes.
les petites captures (moins de N lignes) sont chargees en entier.
"""
import argparse
import json
import sys
import time
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

# validation simple du schema (MongoDB refuse un document qui ne respecte pas ces regles)
FLOW_VALIDATOR = {
    "$jsonSchema": {
        "bsonType": "object",
        "required": ["_id", "scenario", "ts", "id_orig_h", "id_resp_h", "label", "is_malicious"],
        "properties": {
            "_id": {"bsonType": "string"},
            "ts": {"bsonType": ["double", "int", "long"]},
            "id_orig_h": {"bsonType": "string"},
            "id_resp_h": {"bsonType": "string"},
            "label": {"enum": ["Benign", "Malicious", "Unknown"]},
            "is_malicious": {"enum": [0, 1]},
        },
    }
}

DATETIME_COLS = ["ts_dt", "ts_minute"]


def to_records(df):
    """DataFrame -> liste de dict compatibles avec BSON (NaN/NA deviennent None, types python simples)"""
    df = df.copy()
    for c in DATETIME_COLS:
        df[c] = [x.to_pydatetime(warn=False) if pd.notna(x) else None for x in df[c]]
    df = df.rename(columns={"flow_id": "_id"})
    records = []
    cols = list(df.columns)
    for row in df.itertuples(index=False, name=None):
        rec = {}
        for c, v in zip(cols, row):
            if v is None or v is pd.NA or (isinstance(v, float) and v != v):
                rec[c] = None
            elif hasattr(v, "item") and not hasattr(v, "year"):   # numpy int/float -> python
                rec[c] = v.item()
            else:
                rec[c] = v
        records.append(rec)
    return records


def prepare_collection(db, drop=False):
    if drop and config.COLL_FLOWS in db.list_collection_names():
        db[config.COLL_FLOWS].drop()
        print(f"collection {config.COLL_FLOWS} dropped")
    if config.COLL_FLOWS not in db.list_collection_names():
        try:
            db.create_collection(config.COLL_FLOWS, validator=FLOW_VALIDATOR)
        except Exception as e:  # ex: mongomock ne gere pas le validator
            print(f"WARNING: validator not created ({e}); creating simple collection")
            db.create_collection(config.COLL_FLOWS)
    return db[config.COLL_FLOWS]


def create_indexes(coll):
    t0 = time.time()
    for keys, name in config.INDEXES:
        coll.create_index(keys, name=name)
    return round(time.time() - t0, 2)


def load_parquet(coll, path, batch_size=10_000, sample_per_scenario=None):
    """charge un fichier parquet. retourne (inserted, duplicates)
    sample_per_scenario: max de lignes a charger (echantillon regulier 1 ligne sur step)"""
    from pymongo.errors import BulkWriteError
    inserted = dups = 0
    pf = pq.ParquetFile(path)
    step = 1
    if sample_per_scenario and pf.metadata.num_rows > sample_per_scenario:
        step = -(-pf.metadata.num_rows // sample_per_scenario)   # division par exces
    offset = 0
    for batch in pf.iter_batches(batch_size=batch_size):
        pdf = batch.to_pandas()
        if step > 1:
            first = (-offset) % step          # premier index du batch dont la position globale est multiple de step
            pdf = pdf.iloc[first::step]
        offset += batch.num_rows
        records = to_records(pdf)
        if not records:
            continue
        try:
            res = coll.insert_many(records, ordered=False)
            inserted += len(res.inserted_ids)
        except BulkWriteError as e:
            errors = e.details.get("writeErrors", [])
            d = sum(1 for x in errors if x.get("code") == 11000)
            if d != len(errors):
                raise                       # une autre erreur (ex: validation) -> on arrete
            dups += d
            inserted += len(records) - d
    return inserted, dups


def load_reports(db, reports_dir):
    """met provenance + qualité dans MongoDB (un document par scenario, upsert)"""
    n = 0
    for folder, coll_name in (("provenance", config.COLL_PROVENANCE), ("quality", config.COLL_QUALITY)):
        for p in sorted((Path(reports_dir) / folder).glob("*.json")):
            doc = json.loads(p.read_text(encoding="utf-8"))
            db[coll_name].replace_one({"_id": doc["scenario"]}, {**doc, "_id": doc["scenario"]}, upsert=True)
            n += 1
    return n


def main():
    ap = argparse.ArgumentParser(description="Chargement dans MongoDB")
    ap.add_argument("--clean-dir", default=str(config.CLEAN_DIR))
    ap.add_argument("--reports-dir", default=str(config.REPORTS_DIR))
    ap.add_argument("--batch-size", type=int, default=10_000)
    ap.add_argument("--sample-per-scenario", type=int, default=None,
                    help="max de lignes chargees par capture (echantillon regulier)")
    ap.add_argument("--only", default=None, help="charger une seule capture (nom du fichier sans .parquet)")
    ap.add_argument("--skip-done", action="store_true", help="saute les captures deja chargees en entier (reprise)")
    ap.add_argument("--no-indexes", action="store_true", help="ne crée pas les index (a faire a la fin)")
    ap.add_argument("--indexes-only", action="store_true", help="crée seulement les index et les rapports")
    ap.add_argument("--drop", action="store_true", help="efface la collection flows avant de charger")
    args = ap.parse_args()

    files = sorted(Path(args.clean_dir).glob("*.parquet"))
    if args.only:
        files = [f for f in files if f.stem == args.only]
    if not files:
        print("ERROR: no clean file found. Run 02_clean.py first.")
        sys.exit(1)

    try:
        db = config.get_db()
        db.command("ping")
    except Exception as e:
        print(f"ERROR: cannot connect to MongoDB ({config.MONGO_URI}): {e}")
        print("  -> did you run: docker compose up -d ?")
        sys.exit(1)

    coll = prepare_collection(db, args.drop)
    progress = db["load_progress"]          # une ligne par capture finie (pour pouvoir reprendre)
    if args.drop:
        progress.drop()
    if args.indexes_only:
        files = []
    total_ins = total_dup = 0
    t0 = time.time()
    for f in files:
        if args.skip_done and progress.find_one({"_id": f.stem}):
            print(f"- {f.stem}: already loaded, skipped")
            continue
        t1 = time.time()
        ins, dup = load_parquet(coll, f, args.batch_size, args.sample_per_scenario)
        progress.replace_one({"_id": f.stem}, {"_id": f.stem, "inserted": ins, "duplicates": dup}, upsert=True)
        total_ins += ins
        total_dup += dup
        print(f"- {f.stem}: inserted {ins:,}  duplicates skipped {dup:,}  ({time.time() - t1:.1f}s)")
    load_seconds = time.time() - t0

    if args.no_indexes:
        idx_seconds = 0
        print("indexes skipped (--no-indexes): run with --indexes-only at the end")
    else:
        print("creating indexes ...")
        idx_seconds = create_indexes(coll)
    n_reports = load_reports(db, args.reports_dir)

    print(f"done. inserted: {total_ins:,}  duplicates: {total_dup:,}  load: {load_seconds:.1f}s  "
          f"indexes: {idx_seconds}s  reports: {n_reports}")
    print(f"documents in {config.MONGO_DB}.{config.COLL_FLOWS}: {coll.count_documents({}):,}")


if __name__ == "__main__":
    main()
