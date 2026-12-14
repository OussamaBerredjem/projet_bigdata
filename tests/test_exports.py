"""tests de 05_export_samples.py (petit parquet fabriqué, pas besoin de mongo ni de docker)"""
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from tests.conftest import load_script

duckdb = pytest.importorskip("duckdb")


@pytest.fixture
def exp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Path]:
    mod = load_script("05_export_samples.py")
    clean = tmp_path / "clean"
    clean.mkdir()
    n = 1000
    df = pd.DataFrame({
        "uid": [f"u{i}" for i in range(n)],
        "ts": [1.5e9 + i for i in range(n)],
        "id_orig_h": ["10.0.0.1"] * n,
        "id_orig_p": 1000, "id_resp_h": ["10.0.0.2" if i % 2 else "10.0.0.3" for i in range(n)],
        "id_resp_p": 80, "proto": "tcp", "service": None, "duration": 1.0,
        "orig_bytes": 1, "resp_bytes": 1, "conn_state": "SF", "missed_bytes": 0, "history": "S",
        "orig_pkts": 1, "orig_ip_bytes": 10, "resp_pkts": 1, "resp_ip_bytes": 10,
        "label": ["Malicious"] * 900 + ["Benign"] * 100,
        "detailed_label": ["DDoS"] * 900 + ["Benign"] * 100,
        "is_malicious": [1] * 900 + [0] * 100, "total_bytes": 20, "total_pkts": 2,
    })
    ts_dt = pd.Series(pd.to_datetime(df["ts"], unit="s", utc=True), index=df.index)
    df["ts_dt"] = ts_dt
    df["ts_minute"] = ts_dt.dt.floor("min")
    df.to_parquet(clean / "SCEN-1.parquet")
    monkeypatch.setattr(mod, "CLEAN_DIR", clean)
    monkeypatch.setattr(mod, "EXPORT_DIR", tmp_path / "exp")
    monkeypatch.setattr(mod, "PARTS_DIR", tmp_path / "exp" / "_parts")
    return mod, tmp_path / "exp"


def run(mod: Any, args: list[str]) -> None:
    old = sys.argv
    sys.argv = ["05_export_samples.py"] + args
    try:
        mod.main()
    finally:
        sys.argv = old


def test_edges_keep_all_flows(exp: tuple[Any, Path]) -> None:
    mod, out = exp
    run(mod, ["--cap", "200"])
    edges: pd.DataFrame = pd.read_parquet(out / "Neo4j" / "host_edges.parquet")
    assert int(edges["flows"].to_numpy().sum()) == 1000          # aucune ligne perdue par l'agregation
    assert int(edges["malicious_flows"].to_numpy().sum()) == 900


def test_sample_is_stratified_and_keeps_rare_class(exp: tuple[Any, Path]) -> None:
    mod, out = exp
    run(mod, ["--cap", "200"])
    s: pd.DataFrame = pd.read_parquet(out / "XG-BOOST" / "flows_sample.parquet")
    assert int((s["label"].to_numpy() == "Benign").sum()) > 0     # la classe rare reste presente
    assert int((s["label"].to_numpy() == "Malicious").sum()) < 900  # la classe majoritaire est reduite


def test_sample_is_reproducible(exp: tuple[Any, Path]) -> None:
    mod, out = exp
    run(mod, ["--cap", "200", "--seed", "7"])
    df_a: pd.DataFrame = pd.read_parquet(out / "XG-BOOST" / "flows_sample.parquet")
    a = list(df_a["uid"])
    run(mod, ["--cap", "200", "--seed", "7"])
    df_b: pd.DataFrame = pd.read_parquet(out / "XG-BOOST" / "flows_sample.parquet")
    b = list(df_b["uid"])
    assert a == b
