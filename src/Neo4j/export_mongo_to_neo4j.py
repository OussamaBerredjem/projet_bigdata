import os
import subprocess
import sys
import time
from pathlib import Path
from tqdm import tqdm

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

start_time = time.time()
flows = config.get_db()[config.COLL_FLOWS]

OUT_DIR = config.OUTPUTS_NEO4J_DIR
OUT_DIR.mkdir(parents=True, exist_ok=True)
RAW_EDGES = OUT_DIR / "raw_edges.csv"
RAW_NODES = OUT_DIR / "raw_nodes.txt"
EDGES_CSV = OUT_DIR / "edges.csv"
NODES_CSV = OUT_DIR / "nodes.csv"

SCENARIOS = [
    "CTU-IoT-Malware-Capture-1-1",
    "CTU-IoT-Malware-Capture-3-1",
    "CTU-IoT-Malware-Capture-7-1",
    "CTU-IoT-Malware-Capture-8-1",
    "CTU-IoT-Malware-Capture-9-1",
    "CTU-IoT-Malware-Capture-17-1",
    "CTU-IoT-Malware-Capture-20-1",
    "CTU-IoT-Malware-Capture-21-1",
    "CTU-IoT-Malware-Capture-33-1",
    "CTU-IoT-Malware-Capture-34-1",
    "CTU-IoT-Malware-Capture-35-1",
    "CTU-IoT-Malware-Capture-36-1",
    "CTU-IoT-Malware-Capture-39-1",
    "CTU-IoT-Malware-Capture-42-1",
    "CTU-IoT-Malware-Capture-43-1",
    "CTU-IoT-Malware-Capture-44-1",
    "CTU-IoT-Malware-Capture-48-1",
    "CTU-IoT-Malware-Capture-49-1",
    "CTU-IoT-Malware-Capture-52-1",
    "CTU-IoT-Malware-Capture-60-1",
    "CTU-Honeypot-Capture-4-1",
    "CTU-Honeypot-Capture-5-1",
    "CTU-Honeypot-Capture-7-1",
]

BUFFER_SIZE = 16 * 1024 * 1024
total_raw_edges = 0

print("🚀 بدء التصدير والتجميع مع عرض التقدم الحي لكل سيناريو...\n")

with (
    open(RAW_EDGES, "w", buffering=BUFFER_SIZE) as f_edges,
    open(RAW_NODES, "w", buffering=BUFFER_SIZE) as f_nodes,
):

  pbar_scenarios = tqdm(SCENARIOS, desc="التقدم الكلي", unit=" سيناريو")
  for sc in pbar_scenarios:
    pbar_scenarios.set_postfix_str(
        f"الحالي: {sc} | العلاقات: {total_raw_edges:,}"
    )

    pipeline = [
        {"$match": {"_id": {"$gte": f"{sc}:", "$lt": f"{sc};"}}},
        {
            "$group": {
                "_id": {"src": "$id_orig_h", "dst": "$id_resp_h"},
                "flow_count": {"$sum": 1},
                "orig_bytes": {"$sum": {"$ifNull": ["$orig_bytes", 0]}},
                "resp_bytes": {"$sum": {"$ifNull": ["$resp_bytes", 0]}},
                "protos": {"$addToSet": "$proto"},
                "is_malicious": {"$max": "$is_malicious"},
            }
        },
    ]

    cursor = flows.aggregate(pipeline, allowDiskUse=True, batchSize=200000)

    for doc in tqdm(
        cursor, desc=f"  ↳ {sc}", unit=" علاقة", leave=False, mininterval=0.5
    ):
      src = doc["_id"].get("src")
      dst = doc["_id"].get("dst")
      if not src or not dst:
        continue

      cnt = doc["flow_count"]
      ob = doc["orig_bytes"]
      rb = doc["resp_bytes"]
      protos = "|".join(sorted(p for p in doc["protos"] if p))
      mal = 1 if doc["is_malicious"] == 1 else 0

      f_nodes.write(f"{src}\n{dst}\n")
      f_edges.write(f"{src},{dst},{cnt},{ob},{rb},{protos},{mal}\n")
      total_raw_edges += 1

print("\n⏳ المرحلة 2/3: استخراج العقد الفريدة (nodes.csv) على القرص...")
with open(NODES_CSV, "w") as f_out_nodes:
  f_out_nodes.write("ip:ID(Host)\n")
subprocess.run(
    f'LC_ALL=C sort -u --parallel=4 -S 2G "{RAW_NODES}" >> "{NODES_CSV}" && rm "{RAW_NODES}"',
    shell=True,
    check=True,
)

print("⏳ المرحلة 3/3: دمج العلاقات النهائية (edges.csv) على القرص...")
# دمج أي علاقة تكررت بين أكثر من سيناريو عبر فرز خارجي آمن على القرص (صفر RAM)
merge_cmd = f"""
LC_ALL=C sort -t',' -k1,2 --parallel=4 -S 2G "{RAW_EDGES}" | awk -F',' '
BEGIN {{ OFS="," }}
{{
    key = $1 "," $2
    if (key == prev_key) {{
        cnt += $3
        ob += $4
        rb += $5
        if ($7 == "1") mal = 1
        if ($6 != "" && index(protos, $6) == 0) protos = (protos == "" ? $6 : protos "|" $6)
    }} else {{
        if (prev_key != "") {{
            print prev_key, cnt, ob, rb, (ob+rb), protos, (mal == 1 ? "Malicious" : "Benign")
        }}
        prev_key = key
        cnt = $3; ob = $4; rb = $5; protos = $6; mal = $7
    }}
}}
END {{
    if (prev_key != "") {{
        print prev_key, cnt, ob, rb, (ob+rb), protos, (mal == 1 ? "Malicious" : "Benign")
    }}
}}' >> "{EDGES_CSV}" && rm "{RAW_EDGES}"
"""

with open(EDGES_CSV, "w") as f_out_edges:
  f_out_edges.write(
      ":START_ID(Host),:END_ID(Host),flow_count:long,orig_bytes:long,resp_bytes:long,total_bytes:long,protos:string,label:string\n"
  )

subprocess.run(merge_cmd, shell=True, check=True)

edges_mb = os.path.getsize(EDGES_CSV) / (1024 * 1024)
nodes_mb = os.path.getsize(NODES_CSV) / (1024 * 1024)

print(f"\n✅ اكتمل التصدير بالكامل في {(time.time() - start_time)/60:.2f} دقيقة!")
print(f"📁 حجم nodes.csv: {nodes_mb:.1f} MB")
print(f"🔗 حجم edges.csv: {edges_mb:.1f} MB")