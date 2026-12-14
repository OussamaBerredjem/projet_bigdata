import sys
import time
from pathlib import Path
from typing import Any

import pandas as pd
import redis

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

r = redis.Redis(host=config.REDIS_HOST, port=config.REDIS_PORT, decode_responses=True)
r.ping()

STREAM = "flows:stream"
GROUP = "ids"

old = list(r.scan_iter(match="cnt:min:*", count=10000))
for i in range(0, len(old), 1000):
    r.delete(*old[i:i + 1000])
r.delete(STREAM, "top:src", "top:src:mal")
print(f"cleaned {len(old):,} old counter keys")

mc = pd.read_csv(config.OUTPUTS_REDIS_DIR / "minute_counts.csv")
cols: list[str] = [str(c) for c in mc.columns]
print("minute_counts columns:", cols)

tcol: str = next(
    (c for c in cols if any(k in c.lower() for k in ("minute", "ts", "time"))),
    cols[0],
)
scol: str | None = "scenario" if "scenario" in cols else None
num_cols: list[str] = [
    c for c in cols
    if c not in (tcol, scol) and pd.api.types.is_numeric_dtype(mc[c])
]
print("time col:", tcol, "| scenario col:", scol, "| counters:", num_cols)

t0 = time.time()
pipe = r.pipeline(transaction=False)
mc_rows: list[dict[str, Any]] = [
    {str(k): v for k, v in rec.items()} for rec in mc.to_dict("records")
]
for i, row in enumerate(mc_rows, 1):
    t = row[tcol]
    key = f"cnt:min:{t}" if scol is None else f"cnt:min:{row[scol]}:{t}"
    for c in num_cols:
        v = row[c]
        if pd.notna(v):
            pipe.hincrby(key, c, int(v))
    if i % 5000 == 0:
        pipe.execute()
pipe.execute()
print(f"counters: {len(mc_rows):,} rows in {time.time() - t0:.1f}s")

fl = pd.read_parquet(config.OUTPUTS_XGBOOST_DIR / "flows_sample.parquet")
fcols: list[str] = [str(c) for c in fl.columns]
print("flows_sample columns:", fcols)

src: str = "id_orig_h" if "id_orig_h" in fcols else fcols[0]
mal: str | None = "is_malicious" if "is_malicious" in fcols else None

fl_rows: list[dict[str, Any]] = [
    {str(k): v for k, v in rec.items()} for rec in fl.to_dict("records")
]

t0 = time.time()
pipe = r.pipeline(transaction=False)
for i, row in enumerate(fl_rows, 1):
    clean: dict[str, str] = {k: str(v) for k, v in row.items() if pd.notna(v)}
    pipe.xadd(STREAM, clean)  # type: ignore[arg-type]
    host = str(row[src])
    pipe.zincrby("top:src", 1, host)
    if mal is not None and row.get(mal) == 1:
        pipe.zincrby("top:src:mal", 1, host)
    if i % 5000 == 0:
        pipe.execute()
pipe.execute()
print(f"stream: {len(fl_rows):,} flows in {time.time() - t0:.1f}s | XLEN={r.xlen(STREAM):,}")

try:
    r.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
except redis.ResponseError:
    pass 

t0 = time.time()
n = 0
while True:
    resp: Any = r.xreadgroup(GROUP, "worker1", {STREAM: ">"}, count=1000, block=500)
    if not resp:
        break
    entries: list[Any] = resp[0][1]
    ids: list[str] = [str(e[0]) for e in entries]
    r.xack(STREAM, GROUP, *ids)
    n += len(ids)
print(f"replay: {n:,} messages in {time.time() - t0:.1f}s")

top: Any = r.zrevrange("top:src", 0, 4, withscores=True)
print("top 5 sources:", top)