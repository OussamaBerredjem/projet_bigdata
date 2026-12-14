"""01_ingest.py - lecture des fichiers bruts IoT-23 (Zeek conn.log.labeled ou csv) et conversion.

ce que fait le script:
  1. il cherche les fichiers dans input/ (un dossier par capture/scenario)
  2. il lit le fichier par morceaux (chunks) pour ne pas saturer la memoire
  3. il ecrit un fichier parquet dans data/interim/ avec TOUT en texte (pas de nettoyage ici)
  4. il garde la provenance: nom du fichier, numero de ligne, sha256 du fichier original

usage:
  python 01_ingest.py                  # tous les fichiers
  python 01_ingest.py --max-rows 50000 # pour tester vite
  python 01_ingest.py --only CTU-IoT-Malware-Capture-1-1

important: on n'utilise PAS les csv de Kaggle (deja pretraites), seulement les fichiers originaux.
"""
import argparse
import hashlib
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

# dans le conn.log.labeled les separateurs sont des tabulations, mais les 3 dernieres colonnes
# sont separées par 3 espaces (tunnel_parents   label   detailed-label). on gere les 2 cas.
SPLIT_RE = re.compile(r"\t|\s{3,}")

CHUNK_SIZE = 200_000


def normalize_col(name):
    """id.orig_h -> id_orig_h ; detailed-label -> detailed_label"""
    return name.strip().replace(".", "_").replace("-", "_")


def sha256_file(path, block=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            data = f.read(block)
            if not data:
                break
            h.update(data)
    return h.hexdigest()


def find_raw_files(raw_dir):
    """cherche conn.log.labeled et les csv dans le dossier raw"""
    raw_dir = Path(raw_dir)
    files = sorted(raw_dir.rglob("conn.log.labeled")) + sorted(raw_dir.rglob("*.csv"))
    return files


def scenario_name(path, raw_dir):
    """le nom du scenario = le dossier qui contient "bro" (ex: CTU-IoT-Malware-Capture-1-1).
    si il n'y a pas de dossier bro, on prend le premier dossier sous raw/"""
    rel = Path(path).relative_to(raw_dir)
    if "bro" in rel.parts[:-1] and rel.parts.index("bro") > 0:
        return rel.parts[rel.parts.index("bro") - 1]
    return rel.parts[0] if len(rel.parts) > 1 else rel.stem


def _finish_chunk(rows, numbers, fields):
    assert fields is not None
    df = pd.DataFrame(rows, columns=fields)
    df = df.reindex(columns=config.ZEEK_COLUMNS)          # colonnes manquantes -> vide
    df["raw_row"] = numbers      # numero de la ligne dans le fichier original (provenance)
    return df


def parse_zeek_chunks(path, chunk_size=CHUNK_SIZE, max_rows=None, stats=None):
    """generateur: lit un conn.log.labeled et donne des DataFrame de texte.
    stats (dict) est rempli avec le nombre de lignes lues et de lignes malformées."""
    stats = stats if stats is not None else {}
    stats.setdefault("rows_read", 0)
    stats.setdefault("malformed_lines", 0)
    fields = None
    rows = []
    numbers = []
    line_no = 0   # numero de la ligne de donnée (sans les commentaires #)
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line.startswith("#fields"):
                fields = [normalize_col(c) for c in SPLIT_RE.split(line)[1:]]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if fields is None:
                raise ValueError(f"{path}: pas de ligne #fields avant les données")
            parts = SPLIT_RE.split(line)
            line_no += 1
            if len(parts) != len(fields):
                stats["malformed_lines"] += 1       # on compte mais on ne garde pas
                continue
            rows.append(parts)
            numbers.append(line_no)
            stats["rows_read"] += 1
            if max_rows and stats["rows_read"] >= max_rows:
                break
            if len(rows) >= chunk_size:
                yield _finish_chunk(rows, numbers, fields)
                rows, numbers = [], []
    if rows:
        yield _finish_chunk(rows, numbers, fields)


def parse_csv_chunks(path, chunk_size=CHUNK_SIZE, max_rows=None, stats=None):
    """meme chose pour un csv (on lit tout en texte)"""
    stats = stats if stats is not None else {}
    stats.setdefault("rows_read", 0)
    stats.setdefault("malformed_lines", 0)
    start = 0
    for chunk in pd.read_csv(path, dtype=str, chunksize=chunk_size, keep_default_na=False,
                             on_bad_lines="skip"):
        chunk.columns = [normalize_col(c) for c in chunk.columns]
        missing = [c for c in config.REQUIRED_COLUMNS if c not in chunk.columns]
        if missing:
            raise ValueError(f"{path}: colonnes obligatoires manquantes: {missing}")
        if max_rows and start + len(chunk) > max_rows:
            chunk = chunk.iloc[: max_rows - start]
        chunk = chunk.reindex(columns=config.ZEEK_COLUMNS)
        chunk["raw_row"] = range(start + 1, start + 1 + len(chunk))
        start += len(chunk)
        stats["rows_read"] += len(chunk)
        yield chunk
        if max_rows and start >= max_rows:
            break


def ingest_file(path, raw_dir, interim_dir, max_rows=None):
    """ingere un fichier -> parquet interim + meta json. retourne le dict de meta"""
    path = Path(path)
    scenario = scenario_name(path, raw_dir)
    interim_dir = Path(interim_dir)
    interim_dir.mkdir(parents=True, exist_ok=True)
    out_path = interim_dir / f"{scenario}.parquet"
    source_file = str(path.relative_to(raw_dir)).replace("\\", "/")

    stats = {}
    gen = (parse_csv_chunks if path.suffix.lower() == ".csv" else parse_zeek_chunks)(
        path, max_rows=max_rows, stats=stats)

    schema = pa.schema([(c, pa.string()) for c in config.ZEEK_COLUMNS] + [("raw_row", pa.int64())])
    t0 = time.time()
    writer = pq.ParquetWriter(out_path, schema, compression="snappy")
    try:
        for chunk in gen:
            chunk["raw_row"] = chunk["raw_row"].astype("int64")
            writer.write_table(pa.Table.from_pandas(chunk, schema=schema, preserve_index=False))
    finally:
        writer.close()

    meta = {
        "scenario": scenario,
        "source_file": source_file,
        "source_sha256": sha256_file(path),
        "source_size_bytes": path.stat().st_size,
        "rows_read": stats["rows_read"],
        "malformed_lines": stats["malformed_lines"],
        "max_rows_option": max_rows,
        "interim_file": out_path.name,
        "ingested_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ingest_seconds": round(time.time() - t0, 2),
        "pandas_version": pd.__version__,
    }
    (interim_dir / f"{scenario}.meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def main():
    ap = argparse.ArgumentParser(description="Ingestion des fichiers bruts IoT-23")
    ap.add_argument("--raw-dir", default=str(config.RAW_DIR))
    ap.add_argument("--interim-dir", default=str(config.INTERIM_DIR))
    ap.add_argument("--max-rows", type=int, default=None, help="limite de lignes par fichier (test)")
    ap.add_argument("--only", default=None, help="nom d'un seul scenario")
    args = ap.parse_args()

    raw_dir = Path(args.raw_dir)
    files = find_raw_files(raw_dir)
    if args.only:
        files = [f for f in files if scenario_name(f, raw_dir) == args.only]
    if not files:
        print(f"ERROR: no raw file found in {raw_dir}")
        print("  -> download IoT-23 or run: python src/MongoDB/generate_sample.py")
        sys.exit(1)

    print(f"{len(files)} file(s) found")
    for f in files:
        print(f"- ingesting {f.relative_to(raw_dir)} ...")
        try:
            meta = ingest_file(f, raw_dir, args.interim_dir, args.max_rows)
        except ValueError as e:
            print(f"  SKIPPED: {e}")
            continue
        print(f"  rows: {meta['rows_read']:,}  malformed: {meta['malformed_lines']}  time: {meta['ingest_seconds']}s")
    print("done.")


if __name__ == "__main__":
    main()
