import os
import sys
import time
from pathlib import Path
import pandas as pd
from tqdm import tqdm

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

start_time = time.time()
flows = config.get_db()[config.COLL_FLOWS]

projection = {
    "_id": 0,
    "scenario": 1,
    "id_orig_p": 1,
    "id_resp_p": 1,
    "proto": 1,
    "service": 1,
    "duration": 1,
    "orig_bytes": 1,
    "resp_bytes": 1,
    "conn_state": 1,
    "missed_bytes": 1,
    "orig_pkts": 1,
    "orig_ip_bytes": 1,
    "resp_pkts": 1,
    "resp_ip_bytes": 1,
    "is_malicious": 1,
    "detailed_label": 1,
}

scenarios = [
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

samples = []
per_class_limit = 50000

print("🚀 بدء استخراج العينة المتوازنة لـ Kaggle بسرعة فائقة...\n")

pbar = tqdm(scenarios, desc="التقدم الكلي", unit=" سيناريو")
for sc in pbar:
  pbar.set_postfix_str(f"الحالي: {sc} | المجموع: {len(samples):,} صف")
  id_range = {"$gte": f"{sc}:", "$lt": f"{sc};"}

  # سحب عينة مباشرة عبر فهرس _id مع سقف فحص (maxTimeMS) لمنع مسح ملايين السجلات الفارغة
  mal_cursor = (
      flows.find({"_id": id_range, "is_malicious": 1}, projection)
      .limit(per_class_limit)
      .max_time_ms(3000)
  )
  ben_cursor = (
      flows.find({"_id": id_range, "is_malicious": 0}, projection)
      .limit(per_class_limit)
      .max_time_ms(3000)
  )

  try:
    samples.extend(list(mal_cursor))
  except Exception:
    pass  # تخطي الفئة إذا لم توجد في هذا السيناريو خلال 3 ثوانٍ

  try:
    samples.extend(list(ben_cursor))
  except Exception:
    pass

print("\n⏳ جاري خلط البيانات عشوائياً وحفظ ملف CSV...")
df = pd.DataFrame(samples)
df = df.sample(frac=1, random_state=42).reset_index(drop=True)

out_dir = config.OUTPUTS_XGBOOST_DIR
out_dir.mkdir(parents=True, exist_ok=True)
output_file = out_dir / "iot23_balanced.csv"
df.to_csv(output_file, index=False)

elapsed = time.time() - start_time
file_size_mb = os.path.getsize(output_file) / (1024 * 1024)

print(f"\n✅ اكتمل التصدير بنجاح في {elapsed:.1f} ثانية!")
print(f"📁 الملف: {output_file} ({file_size_mb:.1f} MB)")
print(
    f"📊 إجمالي الصفوف: {len(df):,} | السيناريوهات المغطاة:"
    f" {df['scenario'].nunique()}"
)
print("\n⚖️ توزيع الفئات (0 = سليم، 1 = خبيث):")
print(df["is_malicious"].value_counts())