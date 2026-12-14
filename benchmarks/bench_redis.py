"""Benchmark Redis : lectures, écritures, Streams, mémoire, (option) Redis vs MongoDB.

Lit les clés créées par redis_load.py : cnt:min:*, top:src, flows:stream.
Les écritures de test utilisent un préfixe bench:<id>: et sont supprimées à la fin.
"""
import argparse
import json
import os
import platform
import random
import sys
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.common import Recorder, time_calls
import redis


ap = argparse.ArgumentParser()
ap.add_argument("--host", default=os.getenv("REDIS_HOST", "localhost"))
ap.add_argument("--port", type=int, default=int(os.getenv("REDIS_PORT", "6379")))
ap.add_argument("--reads", type=int, default=1000, help="lectures séquentielles")
ap.add_argument("--writes", type=int, default=50000, help="écritures par test")
ap.add_argument("--mongo", action="store_true", help="comparer à MongoDB (optionnel)")
ap.add_argument("--mongo-uri", default=os.getenv("MONGO_URI", "mongodb://localhost:27017/"))
ap.add_argument("--out", default="results")
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)

r = redis.Redis(host=args.host, port=args.port, decode_responses=True)
r.ping()
rec = Recorder("redis")
random.seed(42)

info = r.info()
meta = {
    "redis_version": info.get("redis_version"),
    "dbsize_before": r.dbsize(),
    "used_memory_human_before": info.get("used_memory_human"),
    "platform": platform.platform(),
    "python": sys.version.split()[0],
    "date": time.strftime("%Y-%m-%d %H:%M:%S"),
}

# ------------------------------------------------------------------ lectures
keys = []
for k in r.scan_iter(match="cnt:min:*", count=5000):
    keys.append(k)
    if len(keys) >= 20000:
        break

if keys:
    sample = random.sample(keys, min(args.reads, len(keys)))
    ms = time_calls(lambda i: r.hgetall(sample[i % len(sample)]), args.reads)
    rec.latency("hgetall_counter__seq", ms, notes="1 aller-retour reseau par lecture")

    sub = sample[:1000]

    def pipe_read():
        p = r.pipeline(transaction=False)
        for k in sub:
            p.hgetall(k)
        p.execute()

    ms = time_calls(lambda i: pipe_read(), 20)
    med = sorted(ms)[len(ms) // 2]
    rec.latency("hgetall_counter__pipe1000", ms,
                notes=f"1000 lectures/pipeline -> {1000 / (med / 1000):.0f} lectures/s")
else:
    rec.skip("hgetall_counter", "aucune cle cnt:min:* (lancer redis_load.py d'abord)")

if r.exists("top:src"):
    ms = time_calls(lambda i: r.zrevrange("top:src", 0, 9, withscores=True), args.reads)
    rec.latency("zrevrange_top10", ms, notes="classement des hotes sources")
else:
    rec.skip("zrevrange_top10", "top:src absent")

if r.exists("flows:stream"):
    ms = time_calls(lambda i: r.xrange("flows:stream", "-", "+", count=1000), 50)
    rec.latency("xrange_1000", ms, notes=f"XLEN={r.xlen('flows:stream')}")
else:
    rec.skip("xrange_1000", "flows:stream absent")

# ------------------------------------------------------------------ ecritures
prefix = f"bench:{uuid.uuid4().hex[:8]}:"
N = args.writes
mapping: dict[Any, Any] = {"flows": 10, "malicious_flows": 3, "total_bytes": 123456}
flow: dict[Any, Any] = {
    "scenario": "S", "uid": "C123", "ts": "1540469831.26", "id_orig_h": "192.168.1.1",
    "id_orig_p": "51422", "id_resp_h": "10.0.0.1", "id_resp_p": "443", "proto": "tcp",
    "conn_state": "S0", "orig_pkts": "1", "orig_ip_bytes": "40", "is_malicious": "1",
}
bench_stream = prefix + "stream"

try:
    n_single = min(N, 5000)
    t = time.perf_counter()
    for i in range(n_single):
        r.hset(f"{prefix}h1:{i}", mapping=mapping)
    rec.throughput("hset__single", n_single, time.perf_counter() - t,
                   "sans pipeline (1 aller-retour par commande)")

    for batch in (100, 1000, 10000):
        t = time.perf_counter()
        p = r.pipeline(transaction=False)
        for i in range(N):
            p.hset(f"{prefix}h{batch}:{i}", mapping=mapping)
            if (i + 1) % batch == 0:
                p.execute()
        p.execute()
        rec.throughput(f"hset__pipe{batch}", N, time.perf_counter() - t,
                       f"pipeline par lots de {batch}")

    t = time.perf_counter()
    p = r.pipeline(transaction=False)
    for i in range(N):
        p.xadd(bench_stream, flow)
        if (i + 1) % 1000 == 0:
            p.execute()
    p.execute()
    rec.throughput("xadd__pipe1000", N, time.perf_counter() - t, "12 champs par evenement")

    try:
        per_entry = r.memory_usage(bench_stream, samples=0)
        if per_entry:
            rec.note("stream_memory_per_event",
                     f"{per_entry / N:.1f} octets/evenement ({per_entry} octets pour {N} evenements)")
    except Exception as e:
        meta["stream_memory_error"] = str(e)

    # rejeu via groupe de consommateurs
    r.xgroup_create(bench_stream, "bench", id="0")
    n = 0
    t = time.perf_counter()
    while True:
        resp: Any = r.xreadgroup("bench", "w1", {bench_stream: ">"}, count=1000)
        if not resp:
            break
        ids: list[str] = [str(e[0]) for e in resp[0][1]]
        r.xack(bench_stream, "bench", *ids)
        n += len(ids)
    rec.throughput("stream_replay_xreadgroup", n, time.perf_counter() - t,
                   "lecture + XACK par lots de 1000")
finally:
    cleaned = 0
    batch_keys = []
    for k in r.scan_iter(match=prefix + "*", count=5000):
        batch_keys.append(k)
        if len(batch_keys) >= 1000:
            r.delete(*batch_keys)
            cleaned += len(batch_keys)
            batch_keys = []
    if batch_keys:
        r.delete(*batch_keys)
        cleaned += len(batch_keys)
    meta["bench_keys_deleted"] = cleaned

# ------------------------------------------------------------ memoire (reelle)
info = r.info("memory")
meta["dbsize_after"] = r.dbsize()
meta["used_memory_human_after"] = info.get("used_memory_human")
meta["used_memory_peak_human"] = info.get("used_memory_peak_human")
if keys:
    try:
        meta["bytes_per_counter_key_sample"] = r.memory_usage(keys[0])
    except Exception:
        pass

# ------------------------------------------- comparaison Redis / MongoDB (option)
if args.mongo and keys:
    try:
        from pymongo import MongoClient

        flows = MongoClient(args.mongo_uri, serverSelectionTimeoutMS=5000)["iot23"]["flows"]
        scenarios = sorted({k.split(":", 3)[2] for k in keys})
        for sc in random.sample(scenarios, min(3, len(scenarios))):
            t = time.perf_counter()
            ks = list(r.scan_iter(match=f"cnt:min:{sc}:*", count=5000))
            p = r.pipeline(transaction=False)
            for k in ks:
                p.hget(k, "flows")
            total_r = sum(int(x or 0) for x in p.execute())
            ms_r = (time.perf_counter() - t) * 1000
            t = time.perf_counter()
            total_m = flows.count_documents({"_id": {"$gte": f"{sc}:", "$lt": f"{sc};"}},
                                            maxTimeMS=300000)
            ms_m = (time.perf_counter() - t) * 1000
            rec.latency(f"scenario_total__redis__{sc}", [ms_r],
                        notes=f"total flows (compteurs)={total_r}")
            rec.latency(f"scenario_total__mongodb__{sc}", [ms_m],
                        notes=f"count_documents={total_m} (les totaux peuvent differer : source differente)")
    except Exception as e:
        rec.skip("redis_vs_mongodb", f"{type(e).__name__}: {e}")

rec.save(os.path.join(args.out, "redis_bench.csv"))
with open(os.path.join(args.out, "redis_meta.json"), "w", encoding="utf-8") as f:
    json.dump(meta, f, indent=2, ensure_ascii=False)
