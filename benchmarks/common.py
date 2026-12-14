"""Utilitaires communs : chronométrage, statistiques, écriture CSV."""
import csv
import time

FIELDS = ["component", "test", "runs", "first_ms", "median_ms", "p95_ms",
          "min_ms", "max_ms", "total_s", "ops_per_sec", "notes"]


def percentile(vals, p):
    s = sorted(vals)
    if not s:
        return None
    k = (len(s) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] + (s[c] - s[f]) * (k - f)


def time_calls(fn, n):
    """Appelle fn(i) n fois, renvoie la liste des durées en ms."""
    out = []
    for i in range(n):
        t = time.perf_counter()
        fn(i)
        out.append((time.perf_counter() - t) * 1000.0)
    return out


def _r(x, nd=4):
    return "" if x is None else round(x, nd)


class Recorder:
    def __init__(self, component):
        self.component = component
        self.rows = []

    def _add(self, **kw):
        row = {k: "" for k in FIELDS}
        row["component"] = self.component
        row.update(kw)
        self.rows.append(row)
        print(f"[{self.component}] {row['test']:<40} "
              f"median={row['median_ms']} ms  ops/s={row['ops_per_sec']}  {row['notes']}")

    def latency(self, test, ms_list, first_ms=None, notes=""):
        s = sorted(ms_list)
        self._add(test=test, runs=len(ms_list),
                  first_ms=_r(first_ms if first_ms is not None else ms_list[0]),
                  median_ms=_r(percentile(s, 50)), p95_ms=_r(percentile(s, 95)),
                  min_ms=_r(s[0]), max_ms=_r(s[-1]),
                  total_s=_r(sum(ms_list) / 1000.0), notes=notes)

    def throughput(self, test, ops, seconds, notes=""):
        self._add(test=test, runs=1, total_s=_r(seconds),
                  ops_per_sec=_r(ops / seconds if seconds > 0 else None, 1),
                  notes=(f"{ops} ops. " + notes).strip())

    def note(self, test, text):
        self._add(test=test, notes=text)

    def skip(self, test, reason):
        self._add(test=test, notes="SKIPPED: " + reason)

    def save(self, path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(self.rows)
        print(f"\n-> {path} ({len(self.rows)} lignes)")
