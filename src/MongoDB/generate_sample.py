"""generate_sample.py - fabrique un FAUX petit fichier conn.log.labeled (format Zeek / IoT-23).

attention: ce sont des données synthetiques! on les utilise seulement pour tester
la chaine quand on n'a pas encore telecharger le vrai IoT-23. Ne pas utiliser pour les resultats finaux.

usage:  python generate_sample.py --rows 20000
"""
import argparse
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

HEADER = (
    "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n"
    "#path\tconn\n#open\t2019-01-01-00-00-00\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\t"
    "orig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\t"
    "orig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents   label   detailed-label\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\t"
    "count\tstring\tcount\tcount\tcount\tcount\tset[string]   string   string\n"
)


def make_row(i, rng, t0):
    malicious = rng.random() < 0.7          # on met plus de malicious (comme dans IoT-23)
    ts = t0 + i * rng.uniform(0.01, 0.5)
    if malicious:
        src = f"192.168.100.{rng.choice([103, 103, 103, 107])}"
        dst = rng.choice(["65.127.233.163", "185.244.25.12", "91.121.5.4"] + [f"10.0.{rng.randint(0,5)}.{rng.randint(1,250)}" for _ in range(5)])
        port = rng.choice([23, 23, 2323, 80, 8080])
        label, detail = "Malicious", rng.choice(["PartOfAHorizontalPortScan", "C&C", "DDoS", "Okiru"])
        state, hist, opk, ob = "S0", "S", rng.randint(1, 4), 0
    else:
        src = f"192.168.100.{rng.randint(1, 30)}"
        dst = rng.choice(["8.8.8.8", "52.4.1.9", "34.200.1.2", "192.168.100.1"])
        port = rng.choice([53, 443, 80, 123])
        label, detail = "Benign", "-"
        state, hist, opk, ob = "SF", "ShADadFf", rng.randint(3, 40), rng.randint(40, 5000)
    proto = "udp" if port in (53, 123) else "tcp"
    dur = "-" if state == "S0" and rng.random() < 0.5 else f"{rng.uniform(0, 30):.6f}"
    uid = "C" + "".join(rng.choice("abcdefghijkLMNOPQRstuvwxyz0123456789") for _ in range(16))
    fields = [f"{ts:.6f}", uid, src, str(rng.randint(1024, 65535)), dst, str(port), proto,
              "-", dur, str(ob) if ob else "0", "0" if malicious else str(rng.randint(0, 9000)),
              state, "-", "-", "0", hist, str(opk), str(opk * 60), str(0 if malicious else opk), str(0 if malicious else opk * 80)]
    return "\t".join(fields) + "\t(empty)   " + label + "   " + detail


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--rows", type=int, default=20000)
    p.add_argument("--scenarios", type=int, default=2)
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args()

    rng = random.Random(args.seed)
    for s in range(1, args.scenarios + 1):
        folder = config.RAW_DIR / f"SAMPLE-Capture-{s}-1" / "bro"
        folder.mkdir(parents=True, exist_ok=True)
        lines = [make_row(i, rng, 1525879831.0 + s * 100000) for i in range(args.rows)]
        # on ajoute volontairement des lignes sales pour tester le nettoyage
        if len(lines) > 10:
            lines.append(lines[10])                                         # doublon exact
        if len(lines) > 20:
            lines.append(lines[20].replace(lines[20].split("\t")[3], "99999", 1))  # port invalide
        lines.append("ligne cassée sans tabulations")                      # ligne malformée
        (folder / "conn.log.labeled").write_text(HEADER + "\n".join(lines) + "\n#close\t2019-01-01-01-00-00\n", encoding="utf-8")
        print(f"sample written: {folder / 'conn.log.labeled'}")


if __name__ == "__main__":
    main()
