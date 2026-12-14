"""test_clean.py - tests du nettoyage et du chargement (ils marchent sans docker, avec mongomock)

lancer:  pytest -v
"""
import pandas as pd
import pytest

import config

HEADER = ("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\t"
          "resp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\t"
          "resp_pkts\tresp_ip_bytes\ttunnel_parents   label   detailed-label\n")


def zeek_line(uid="C1", ts="1525879831.015811", src="192.168.100.103", sport="51524", dst="65.127.233.163",
              dport="23", label="Malicious", detail="PartOfAHorizontalPortScan", duration="2.99"):
    return "\t".join([ts, uid, src, sport, dst, dport, "tcp", "-", duration, "0", "0", "S0", "-", "-", "0", "S",
                      "3", "180", "0", "0"]) + f"\t(empty)   {label}   {detail}\n"


def raw_df(ingest, tmp_path, lines):
    """fabrique un DataFrame 'interim' a partir de lignes zeek (on passe par le vrai parser)"""
    f = tmp_path / "conn.log.labeled"
    f.write_text(HEADER + "".join(lines), encoding="utf-8")
    chunks = list(ingest.parse_zeek_chunks(f))
    df = pd.concat(chunks, ignore_index=True)
    df["scenario"] = "TEST-1-1"
    df["source_file"] = "TEST-1-1/bro/conn.log.labeled"
    return df


# ------------------------------------------------------------------ ingestion

def test_parse_zeek_last_three_columns(ingest, tmp_path):
    df = raw_df(ingest, tmp_path, [zeek_line()])
    assert df.loc[0, "label"] == "Malicious"
    assert df.loc[0, "detailed_label"] == "PartOfAHorizontalPortScan"
    assert df.loc[0, "id_orig_h"] == "192.168.100.103"   # le nom id.orig_h est normalisé


def test_malformed_line_is_counted(ingest, tmp_path):
    f = tmp_path / "conn.log.labeled"
    f.write_text(HEADER + zeek_line() + "ligne cassée\n", encoding="utf-8")
    stats = {}
    list(ingest.parse_zeek_chunks(f, stats=stats))
    assert stats["rows_read"] == 1 and stats["malformed_lines"] == 1


def test_scenario_name(ingest, tmp_path):
    p = tmp_path / "CTU-IoT-Malware-Capture-1-1" / "bro" / "conn.log.labeled"
    assert ingest.scenario_name(p, tmp_path) == "CTU-IoT-Malware-Capture-1-1"


def test_scenario_name_nested_layout(ingest, tmp_path):
    # structure de l'archive officielle (avec des dossiers en plus avant le scenario)
    p = tmp_path / "opt" / "Malware-Project" / "IoTScenarios" / "CTU-Honeypot-Capture-4-1" / "bro" / "conn.log.labeled"
    assert ingest.scenario_name(p, tmp_path) == "CTU-Honeypot-Capture-4-1"


# ------------------------------------------------------------------ nettoyage

def test_missing_tokens_become_null(ingest, clean, tmp_path):
    df, _ = clean.clean_chunk(raw_df(ingest, tmp_path, [zeek_line(duration="-")]))
    assert pd.isna(df.loc[0, "duration"])
    assert pd.isna(df.loc[0, "service"])


def test_types_and_derived_columns(ingest, clean, tmp_path):
    df, stats = clean.clean_chunk(raw_df(ingest, tmp_path, [zeek_line()]))
    assert stats["rows_out"] == 1
    assert df.loc[0, "id_resp_p"] == 23
    assert df.loc[0, "is_malicious"] == 1
    assert df.loc[0, "total_bytes"] == 180
    assert df.loc[0, "flow_id"] == "TEST-1-1:C1"
    assert df.loc[0, "ts_minute"].second == 0


@pytest.mark.parametrize("kwargs,reason", [
    ({"sport": "99999"}, "bad_port"),
    ({"dport": "-5"}, "bad_port"),
    ({"src": "999.1.1.1"}, "bad_ip"),
    ({"ts": "abc"}, "bad_timestamp"),
    ({"duration": "-3"}, "negative_value"),
])
def test_invalid_rows_are_dropped(ingest, clean, tmp_path, kwargs, reason):
    lines = [zeek_line(uid="OK"), zeek_line(uid="BAD", **kwargs)]
    df, stats = clean.clean_chunk(raw_df(ingest, tmp_path, lines))
    assert list(df["uid"]) == ["OK"]
    assert stats["dropped"][reason] == 1


def test_duplicates_in_chunk(ingest, clean, tmp_path):
    # doublons entre morceaux: geres par le _id Mongo (scenario:uid), pas ici (RAM)
    raw = raw_df(ingest, tmp_path, [zeek_line(uid="A"), zeek_line(uid="A"), zeek_line(uid="B")])
    df, stats = clean.clean_chunk(raw)
    assert len(df) == 2 and stats["dropped"]["duplicate"] == 1


@pytest.mark.parametrize("value,expected", [
    ("Malicious", "Malicious"), (" benign ", "Benign"), ("BENIGN", "Benign"),
    ("blabla", "Unknown"), (None, "Unknown"), (float("nan"), "Unknown"),
])
def test_normalize_label(clean, value, expected):
    assert clean.normalize_label(value) == expected


def test_benign_detailed_label(ingest, clean, tmp_path):
    df, _ = clean.clean_chunk(raw_df(ingest, tmp_path, [zeek_line(label="Benign", detail="-")]))
    assert df.loc[0, "detailed_label"] == "Benign"


def test_all_rows_dropped_gives_warning_in_report(ingest, clean, tmp_path):
    raw = raw_df(ingest, tmp_path, [zeek_line(sport="99999")])
    df, stats = clean.clean_chunk(raw)
    acc = clean.QualityAccumulator()
    acc.add(df, stats)
    assert "no valid row left after cleaning" in acc.report("TEST")["warnings"][0]


def test_clean_columns_match_schema(ingest, clean, tmp_path):
    df, _ = clean.clean_chunk(raw_df(ingest, tmp_path, [zeek_line()]))
    assert list(df.columns) == [f.name for f in clean.CLEAN_SCHEMA]


# ------------------------------------------------------------------ chaine complete + mongo (mongomock)

def test_full_pipeline_with_mongomock(ingest, clean, mongo_load, queries, tmp_path):
    mongomock = pytest.importorskip("mongomock")
    import bson

    raw_dir = tmp_path / "raw"
    folder = raw_dir / "TEST-9-1" / "bro"
    folder.mkdir(parents=True)
    lines = [zeek_line(uid=f"U{i}", label="Malicious" if i % 3 else "Benign",
                       detail="Okiru" if i % 3 else "-") for i in range(50)]
    lines.append(zeek_line(uid="U1"))             # doublon
    (folder / "conn.log.labeled").write_text(HEADER + "".join(lines), encoding="utf-8")

    ingest.ingest_file(raw_dir / "TEST-9-1" / "bro" / "conn.log.labeled", raw_dir, tmp_path / "interim")
    q = clean.clean_scenario(tmp_path / "interim" / "TEST-9-1.parquet", tmp_path / "clean", tmp_path / "reports")
    assert q["rows_in"] == 51 and q["rows_out"] == 50

    # provenance
    prov = (tmp_path / "reports" / "provenance" / "TEST-9-1.json").read_text(encoding="utf-8")
    assert "source_sha256" in prov

    db = mongomock.MongoClient()["test"]
    coll = mongo_load.prepare_collection(db)
    ins, dup = mongo_load.load_parquet(coll, tmp_path / "clean" / "TEST-9-1.parquet", batch_size=20)
    assert (ins, dup) == (50, 0)
    # on recharge: rien de nouveau (chargement idempotent)
    ins2, dup2 = mongo_load.load_parquet(coll, tmp_path / "clean" / "TEST-9-1.parquet", batch_size=20)
    assert (ins2, dup2) == (0, 50)
    assert coll.count_documents({}) == 50

    # les documents doivent etre encodables en BSON
    bson.encode(coll.find_one())

    mongo_load.create_indexes(coll)
    assert len(coll.index_information()) >= len(config.INDEXES)

    desc, pipeline = queries.build_queries(5)["label_distribution"]
    res = {r["_id"]: r["flows"] for r in coll.aggregate(pipeline)}
    assert res["Malicious"] + res["Benign"] == 50
