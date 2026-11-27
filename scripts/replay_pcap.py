"""Replay dataset flows (CICFlowMeter CSV) into the `flows` stream for repeatable demos and tests.

usage: python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/<file>.csv --limit 2000 --rate 50
       python scripts/replay_pcap.py --csv <file>.csv --label-filter "DoS attacks-Hulk"
       python scripts/replay_pcap.py --csv <file>.csv --sample 2000 --seed 42

Every CSV row becomes one FlowRecord (docs/alert_format.md); feature names are not changed.
A CSV with the columns Src IP, Src Port and Dst IP (the 20-02-2018 file of CSE-CIC-IDS2018) gives
FlowRecords with the addresses and the source port of its rows. The other files carry no
addresses; their flows get the lab addresses of --src-ip and --dst-ip.
"""

import argparse
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agents"))
from agents.common.flow_record import flow_record_from_cic_row
from agents.common.queue import Queue

CHUNK_ROWS = 20_000
ADDRESS_COLUMNS = ("Src IP", "Dst IP")
# addresses for CSV files without Src IP / Dst IP: attacker and victim of docs/lab_testbed.md
LAB_ATTACKER, LAB_VICTIM = "192.168.56.10", "192.168.56.20"


def iter_rows(csv_path: str, label_filter: str | None):
    """Rows of the CSV as dicts; skips repeated header rows and, with a filter, other labels."""
    import pandas as pd

    wanted = label_filter.strip().lower() if label_filter else None
    for chunk in pd.read_csv(csv_path, chunksize=CHUNK_ROWS, low_memory=False, on_bad_lines="warn"):
        chunk = chunk.rename(columns=lambda c: str(c).strip())
        for row in chunk.to_dict("records"):
            label = str(row.get("Label", "")).strip()
            if label.lower() == "label":
                continue
            if wanted is not None and label.lower() != wanted:
                continue
            yield label, row


def sample_rows(csv_path: str, label_filter: str | None, count: int, seed: int):
    """`count` rows drawn uniformly at random from the rows that pass the filter, in random order.

    One pass over the file: every row gets a random key and the rows with the smallest keys are
    kept. The same file, filter, count and seed always give the same rows in the same order.
    """
    import numpy as np
    import pandas as pd

    wanted = label_filter.strip().lower() if label_filter else None
    rng = np.random.default_rng(seed)
    kept: list[tuple[float, str, dict]] = []  # (key, label, row), smallest key first
    for chunk in pd.read_csv(csv_path, chunksize=CHUNK_ROWS, low_memory=False, on_bad_lines="warn"):
        chunk = chunk.rename(columns=lambda c: str(c).strip())
        keys = rng.random(len(chunk))
        if "Label" in chunk.columns:
            labels = chunk["Label"].astype(str).str.strip()
        else:
            labels = pd.Series("", index=chunk.index)
        lowered = labels.str.lower()
        passes = (lowered != "label").to_numpy()
        if wanted is not None:
            passes = passes & (lowered == wanted).to_numpy()
        if len(kept) >= count:
            passes = passes & (keys < kept[-1][0])  # only rows that would replace a kept one
        positions = np.flatnonzero(passes)
        if not len(positions):
            continue
        rows = chunk.iloc[positions].to_dict("records")
        kept.extend(zip(keys[positions].tolist(), labels.iloc[positions].tolist(), rows))
        kept.sort(key=lambda item: item[0])
        del kept[count:]
    for _, label, row in kept:
        yield label, row


def has_addresses(row: dict) -> bool:
    """The row carries its own source and destination address."""
    return all(str(row.get(name, "")).strip().lower() not in ("", "nan", "none") for name in ADDRESS_COLUMNS)


def flow_records(rows, *, sensor_id: str, src_ip: str, dst_ip: str, limit: int = 0):
    """(label, FlowRecord, addresses from the CSV) for every row, at most `limit` rows when it is set.

    The addresses and the source port of a row are used when the CSV has them; `src_ip` and
    `dst_ip` stand in for a row without them.
    """
    for sequence, (label, row) in enumerate(rows):
        if limit and sequence >= limit:
            break
        record = flow_record_from_cic_row(
            row, sensor_id=sensor_id, sequence=sequence, default_src_ip=src_ip, default_dst_ip=dst_ip
        )
        yield label, record, has_addresses(row)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--csv", required=True, help="CICFlowMeter CSV file")
    p.add_argument("--rate", type=float, default=20, help="flows per second, 0 = as fast as possible")
    p.add_argument("--limit", type=int, default=0, help="stop after this many flows, 0 = whole file")
    p.add_argument("--label-filter", default=None, help="replay only rows with this dataset label")
    p.add_argument(
        "--sample", type=int, default=0, help="replay this many rows drawn at random from the whole file"
    )
    p.add_argument("--seed", type=int, default=42, help="random seed of --sample")
    p.add_argument("--sensor-id", default="replay", help="sensor_id of the replayed flows")
    p.add_argument("--src-ip", default=LAB_ATTACKER, help="src_ip when the CSV has no 'Src IP' column")
    p.add_argument("--dst-ip", default=LAB_VICTIM, help="dst_ip when the CSV has no 'Dst IP' column")
    a = p.parse_args()

    q = Queue(group="replay", consumer="replay")
    labels: Counter = Counter()
    sent = from_csv = 0
    started = time.perf_counter()
    if a.sample:
        rows = sample_rows(a.csv, a.label_filter, a.sample, a.seed)
    else:
        rows = iter_rows(a.csv, a.label_filter)
    records = flow_records(rows, sensor_id=a.sensor_id, src_ip=a.src_ip, dst_ip=a.dst_ip, limit=a.limit)
    for label, record, real_addresses in records:
        q.publish("flows", record)
        labels[label] += 1
        sent += 1
        from_csv += real_addresses
        if a.rate > 0:
            time.sleep(1 / a.rate)
    seconds = time.perf_counter() - started
    print(f"replay finished: {sent} flows in {seconds:.1f}s")
    for label, count in labels.most_common():
        print(f"  {label}: {count}")
    if sent:
        print(
            f"addresses: from the CSV for {from_csv} flows, "
            f"lab addresses {a.src_ip} -> {a.dst_ip} for {sent - from_csv}"
        )
    else:
        print("no rows matched - check --csv and --label-filter")


if __name__ == "__main__":
    main()
