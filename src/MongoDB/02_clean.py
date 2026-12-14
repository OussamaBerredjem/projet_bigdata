"""02_clean.py - nettoyage, controle qualité et provenance.

entrée : data/interim/<scenario>.parquet   (sortie de 01_ingest.py)
sorties:
  - data/clean/<scenario>.parquet           -> données propres (pour MongoDB et pour les personnes 2 et 3)
  - reports/quality/<scenario>.json         -> rapport de qualité (lignes supprimees, valeurs manquantes, labels...)
  - reports/provenance/<scenario>.json      -> d'ou vient chaque fichier (sha256, dates, versions)
  - reports/quality_report.md               -> resume de tous les scenarios

regles de nettoyage (on ne devine pas les valeurs manquantes, on les laisse a null):
  1. "-" et "(empty)" deviennent des valeurs manquantes
  2. conversion des types (nombres, ports...)
  3. on supprime: uid manquant, ts invalide, IP invalide, port hors 0-65535, valeur negative, doublon
  4. label normalisé en Benign / Malicious / Unknown
  5. on ajoute des colonnes utiles: flow_id, is_malicious, ts_dt, ts_minute, total_bytes, total_pkts
"""
import argparse
import ipaddress
import json
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

MISSING_TOKENS = ["-", "(empty)", ""]

INT_COLS = ["id_orig_p", "id_resp_p", "orig_bytes", "resp_bytes", "missed_bytes",
            "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
FLOAT_COLS = ["ts", "duration"]
STR_COLS = ["uid", "id_orig_h", "id_resp_h", "proto", "service", "conn_state",
            "local_orig", "local_resp", "history", "tunnel_parents", "label", "detailed_label"]

# schema final du parquet propre (ordre des colonnes = ordre dans MongoDB)
CLEAN_SCHEMA = pa.schema([
    ("flow_id", pa.string()),
    ("scenario", pa.string()),
    ("source_file", pa.string()),
    ("raw_row", pa.int64()),
    ("ts", pa.float64()),
    ("ts_dt", pa.timestamp("ns", tz="UTC")),
    ("ts_minute", pa.timestamp("ns", tz="UTC")),
    ("uid", pa.string()),
    ("id_orig_h", pa.string()),
    ("id_orig_p", pa.int64()),
    ("id_resp_h", pa.string()),
    ("id_resp_p", pa.int64()),
    ("proto", pa.string()),
    ("service", pa.string()),
    ("duration", pa.float64()),
    ("orig_bytes", pa.int64()),
    ("resp_bytes", pa.int64()),
    ("conn_state", pa.string()),
    ("local_orig", pa.string()),
    ("local_resp", pa.string()),
    ("missed_bytes", pa.int64()),
    ("history", pa.string()),
    ("orig_pkts", pa.int64()),
    ("orig_ip_bytes", pa.int64()),
    ("resp_pkts", pa.int64()),
    ("resp_ip_bytes", pa.int64()),
    ("tunnel_parents", pa.string()),
    ("label", pa.string()),
    ("detailed_label", pa.string()),
    ("is_malicious", pa.int8()),
    ("total_bytes", pa.int64()),
    ("total_pkts", pa.int64()),
])

DROP_REASONS = ["missing_uid", "bad_timestamp", "bad_ip", "bad_port", "negative_value", "duplicate"]


# ---------------------------------------------------------------- fonctions de base

def normalize_label(value):
    """Benign / Malicious / Unknown (on accepte benign, BENIGN, ' malicious ' ...)"""
    if value is None or (isinstance(value, float) and np.isnan(value)) or value is pd.NA:
        return "Unknown"
    v = str(value).strip().lower()
    if v == "benign":
        return "Benign"
    if v == "malicious":
        return "Malicious"
    return "Unknown"


def is_valid_ip(value):
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _valid_ip_series(s: pd.Series) -> pd.Series:
    # on teste seulement les valeurs uniques (il y a peu d'IP différentes, c'est rapide)
    cache = {ip: is_valid_ip(ip) for ip in s.dropna().unique()}
    return s.map(cache).fillna(False).astype(bool)


def _to_int(s: pd.Series) -> pd.Series:
    """texte -> entier nullable (Int64). Les valeurs non entieres deviennent null."""
    n = pd.Series(pd.to_numeric(s, errors="coerce"), index=s.index)
    n = n.where(n == n.round())
    return n.astype("Int64")


def clean_chunk(df, seen=None):
    """nettoie un morceau de données.
    df   : DataFrame de l'ingestion (texte) avec colonnes scenario, source_file, raw_row
    seen : set des flow_id deja vus (pour les doublons entre morceaux)
    retourne (df_propre, stats) ou stats contient rows_in, rows_out, dropped{raison: n}
    """
    seen = seen if seen is not None else set()
    df = df.copy()
    stats: dict[str, Any] = {"rows_in": int(len(df)), "dropped": {r: 0 for r in DROP_REASONS}}

    # 1. valeurs manquantes + espaces
    df = df.replace(MISSING_TOKENS, np.nan)
    for c in STR_COLS:
        df[c] = df[c].astype("object")
        df[c] = df[c].map(lambda x: x.strip() if isinstance(x, str) else x)

    # 2. types
    for c in FLOAT_COLS:
        df[c] = pd.Series(pd.to_numeric(df[c], errors="coerce"), index=df.index).astype("float64")
    for c in INT_COLS:
        df[c] = _to_int(df[c])

    # 3. suppression des lignes invalides (chaque ligne est comptee une seule fois, pour la 1ere raison)
    keep = pd.Series(True, index=df.index)

    def drop(reason, bad):
        nonlocal keep
        bad = bad & keep
        stats["dropped"][reason] += int(bad.sum())
        keep = keep & ~bad

    drop("missing_uid", df["uid"].isna())
    drop("bad_timestamp", df["ts"].isna() | (df["ts"] <= 0))
    drop("bad_ip", ~_valid_ip_series(df["id_orig_h"]) | ~_valid_ip_series(df["id_resp_h"]))
    port_bad = pd.Series(False, index=df.index)
    for c in ["id_orig_p", "id_resp_p"]:
        port_bad = port_bad | df[c].isna() | (df[c].fillna(0) < 0) | (df[c].fillna(0) > 65535)
    drop("bad_port", port_bad)
    neg = pd.Series(False, index=df.index)
    for c in ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "missed_bytes"]:
        neg = neg | (df[c].fillna(0) < 0)
    drop("negative_value", neg)

    df["flow_id"] = df["scenario"].astype(str) + ":" + df["uid"].astype(str)
    # doublons: dans le morceau et avec les morceaux d'avant
    # RAM: on ne garde plus de set global (trop gros pour 70M lignes sur 8 Go).
    # doublons entre morceaux: le _id Mongo (scenario:uid) les refuse au chargement.
    dup = df["flow_id"].duplicated(keep="first")
    drop("duplicate", dup & keep)

    df = df[keep].copy()

    # 4. label
    df["label"] = df["label"].map(normalize_label)
    df["detailed_label"] = df["detailed_label"].astype(object).fillna("None")
    df.loc[df["label"] == "Benign", "detailed_label"] = "Benign"   # dans IoT-23 le detail est vide pour benign

    # 5. colonnes ajoutées
    df["is_malicious"] = (df["label"] == "Malicious").astype("int8")
    df["ts_dt"] = pd.Series(pd.to_datetime(df["ts"], unit="s", utc=True), index=df.index)
    df["ts_minute"] = df["ts_dt"].dt.floor("min")
    df["total_bytes"] = (df["orig_ip_bytes"].fillna(0) + df["resp_ip_bytes"].fillna(0)).astype("Int64")
    df["total_pkts"] = (df["orig_pkts"].fillna(0) + df["resp_pkts"].fillna(0)).astype("Int64")
    df["raw_row"] = df["raw_row"].astype("int64")

    df = df[[f.name for f in CLEAN_SCHEMA]].reset_index(drop=True)
    stats["rows_out"] = int(len(df))
    return df, stats


# ---------------------------------------------------------------- rapport de qualité

class QualityAccumulator:
    """on cumule les stats morceau par morceau (pour ne pas garder tout en memoire)"""

    def __init__(self):
        self.rows_in = 0
        self.rows_out = 0
        self.dropped = Counter()
        self.missing = Counter()
        self.labels = Counter()
        self.detailed = Counter()
        self.protos = Counter()
        self.ts_min: float | None = None
        self.ts_max: float | None = None

    def add(self, clean_df, stats):
        self.rows_in += stats["rows_in"]
        self.rows_out += stats["rows_out"]
        self.dropped.update(stats["dropped"])
        for c in clean_df.columns:
            self.missing[c] += int(clean_df[c].isna().sum())
        self.labels.update(clean_df["label"].value_counts().to_dict())
        self.detailed.update(clean_df["detailed_label"].value_counts().to_dict())
        self.protos.update(clean_df["proto"].fillna("NA").value_counts().to_dict())
        if len(clean_df):
            lo, hi = float(clean_df["ts"].min()), float(clean_df["ts"].max())
            self.ts_min = lo if self.ts_min is None else min(self.ts_min, lo)
            self.ts_max = hi if self.ts_max is None else max(self.ts_max, hi)

    def report(self, scenario):
        benign = self.labels.get("Benign", 0)
        malicious = self.labels.get("Malicious", 0)
        warnings = []
        if self.rows_out == 0:
            warnings.append("no valid row left after cleaning")
        if benign == 0 or malicious == 0:
            warnings.append("only one class in this scenario (no benign or no malicious)")
        elif max(benign, malicious) / min(benign, malicious) > 10:
            warnings.append("strong class imbalance (ratio > 10)")
        if self.labels.get("Unknown", 0):
            warnings.append("some rows have an unknown label")
        missing_pct = {c: round(100 * n / self.rows_out, 2) for c, n in self.missing.items()} if self.rows_out else {}
        return {
            "scenario": scenario,
            "rows_in": self.rows_in,
            "rows_out": self.rows_out,
            "rows_dropped": self.rows_in - self.rows_out,
            "dropped_by_reason": dict(self.dropped),
            "label_counts": dict(self.labels),
            "detailed_label_counts": dict(self.detailed.most_common()),
            "imbalance_ratio_majority_minority": (round(max(benign, malicious) / min(benign, malicious), 2)
                                                   if benign and malicious else None),
            "proto_counts": dict(self.protos),
            "missing_pct_by_column": missing_pct,
            "ts_min": self.ts_min,
            "ts_max": self.ts_max,
            "warnings": warnings,
        }


def write_markdown_report(reports_dir):
    """fait un resume lisible de tous les scenarios dans reports/quality_report.md"""
    qdir = Path(reports_dir) / "quality"
    reports = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(qdir.glob("*.json"))]
    lines = ["# Quality report - IoT-23", "",
             f"generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}", "",
             "| scenario | rows in | rows out | dropped | benign | malicious | imbalance |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    tot = Counter()
    for r in reports:
        lc = r["label_counts"]
        lines.append(f"| {r['scenario']} | {r['rows_in']:,} | {r['rows_out']:,} | {r['rows_dropped']:,} | "
                     f"{lc.get('Benign', 0):,} | {lc.get('Malicious', 0):,} | {r['imbalance_ratio_majority_minority']} |")
        tot["in"] += r["rows_in"]; tot["out"] += r["rows_out"]
        tot["benign"] += lc.get("Benign", 0); tot["mal"] += lc.get("Malicious", 0)
    lines.append(f"| **TOTAL** | {tot['in']:,} | {tot['out']:,} | {tot['in'] - tot['out']:,} | {tot['benign']:,} | {tot['mal']:,} | |")
    lines += ["", "## Dropped rows by reason", ""]
    for r in reports:
        d = {k: v for k, v in r["dropped_by_reason"].items() if v}
        lines.append(f"- {r['scenario']}: {d if d else 'nothing dropped'}")
    lines += ["", "## Warnings", ""]
    any_warn = False
    for r in reports:
        for w in r["warnings"]:
            lines.append(f"- {r['scenario']}: {w}")
            any_warn = True
    if not any_warn:
        lines.append("- none")
    (Path(reports_dir) / "quality_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- traitement d'un scenario

def clean_scenario(interim_path, clean_dir, reports_dir, also_csv=False):
    interim_path = Path(interim_path)
    scenario = interim_path.stem
    meta_path = interim_path.with_suffix(".meta.json")
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}

    clean_dir, reports_dir = Path(clean_dir), Path(reports_dir)
    for d in (clean_dir, reports_dir / "quality", reports_dir / "provenance"):
        d.mkdir(parents=True, exist_ok=True)
    out_path = clean_dir / f"{scenario}.parquet"

    seen, acc = set(), QualityAccumulator()
    pf = pq.ParquetFile(interim_path)
    writer = pq.ParquetWriter(out_path, CLEAN_SCHEMA, compression="snappy")
    csv_first = True
    try:
        for batch in pf.iter_batches(batch_size=200_000):
            raw = batch.to_pandas()
            raw["scenario"] = scenario
            raw["source_file"] = meta.get("source_file", interim_path.name)
            clean, stats = clean_chunk(raw, seen)
            acc.add(clean, stats)
            writer.write_table(pa.Table.from_pandas(clean, schema=CLEAN_SCHEMA, preserve_index=False))
            if also_csv:
                clean.to_csv(clean_dir / f"{scenario}.csv", mode="w" if csv_first else "a",
                             header=csv_first, index=False)
                csv_first = False
    finally:
        writer.close()

    quality = acc.report(scenario)
    (reports_dir / "quality" / f"{scenario}.json").write_text(json.dumps(quality, indent=2), encoding="utf-8")

    provenance = {
        **meta,
        "clean_file": out_path.name,
        "rows_in": quality["rows_in"],
        "rows_out": quality["rows_out"],
        "cleaned_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cleaning_rules": ["missing tokens -> null", "type conversion", "drop: " + ", ".join(DROP_REASONS),
                           "label normalisation", "derived columns"],
        "python_version": platform.python_version(),
        "pandas_version": pd.__version__,
    }
    (reports_dir / "provenance" / f"{scenario}.json").write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    return quality


def main():
    ap = argparse.ArgumentParser(description="Nettoyage des données IoT-23")
    ap.add_argument("--interim-dir", default=str(config.INTERIM_DIR))
    ap.add_argument("--clean-dir", default=str(config.CLEAN_DIR))
    ap.add_argument("--reports-dir", default=str(config.REPORTS_DIR))
    ap.add_argument("--csv", action="store_true", help="export aussi en csv (plus lent et plus gros)")
    ap.add_argument("--only", default=None)
    ap.add_argument("--skip-existing", action="store_true", help="saute les captures deja nettoyees (reprise)")
    args = ap.parse_args()

    files = sorted(Path(args.interim_dir).glob("*.parquet"))
    if args.only:
        files = [f for f in files if f.stem == args.only]
    if not files:
        print("ERROR: no interim file found. Run 01_ingest.py first.")
        sys.exit(1)

    for f in files:
        if args.skip_existing and (Path(args.reports_dir) / "quality" / f"{f.stem}.json").exists():
            print(f"- skip {f.stem} (already cleaned)")
            continue
        print(f"- cleaning {f.stem} ...")
        q = clean_scenario(f, args.clean_dir, args.reports_dir, args.csv)
        print(f"  in: {q['rows_in']:,}  out: {q['rows_out']:,}  dropped: {q['rows_dropped']:,}  labels: {q['label_counts']}")
        for w in q["warnings"]:
            print(f"  WARNING: {w}")
    write_markdown_report(args.reports_dir)
    print(f"done. clean files in {args.clean_dir}, report in {Path(args.reports_dir) / 'quality_report.md'}")


if __name__ == "__main__":
    main()
