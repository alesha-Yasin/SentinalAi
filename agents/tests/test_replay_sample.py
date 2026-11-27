"""scripts/replay_pcap.py: the seeded random sample (--sample / --seed) and the addresses of the flows."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "replay_pcap.py"
HEADER = "Dst Port,Flow Duration,Label"


@pytest.fixture(scope="module")
def replay():
    spec = importlib.util.spec_from_file_location("replay_pcap", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def csv_file(tmp_path):
    """600 rows numbered by Dst Port: 400 Benign, 200 SSH-Bruteforce, with two repeated header rows."""
    lines = [HEADER]
    for i in range(600):
        if i in (150, 450):
            lines.append(HEADER)
        lines.append(f"{i},{i * 10},{'SSH-Bruteforce' if i % 3 == 0 else 'Benign'}")
    path = tmp_path / "flows.csv"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def ports(replay, csv_file, label_filter=None, count=100, seed=42):
    return [int(row["Dst Port"]) for _, row in replay.sample_rows(csv_file, label_filter, count, seed)]


def test_sample_has_the_requested_size_and_no_row_twice(replay, csv_file):
    sample = ports(replay, csv_file)
    assert len(sample) == len(set(sample)) == 100
    assert all(0 <= port < 600 for port in sample)


def test_sample_is_spread_over_the_file_and_in_random_order(replay, csv_file):
    sample = ports(replay, csv_file)
    assert sample != sorted(sample)
    assert min(sample) < 150 and max(sample) > 450  # rows before and after both header repeats


def test_same_seed_gives_the_same_rows_in_the_same_order(replay, csv_file):
    assert ports(replay, csv_file, seed=42) == ports(replay, csv_file, seed=42)
    assert ports(replay, csv_file, seed=42) != ports(replay, csv_file, seed=7)


def test_sample_does_not_depend_on_the_chunk_size(replay, csv_file, monkeypatch):
    whole_file_in_one_chunk = ports(replay, csv_file)
    monkeypatch.setattr(replay, "CHUNK_ROWS", 64)
    assert ports(replay, csv_file) == whole_file_in_one_chunk


def test_sample_respects_the_label_filter(replay, csv_file):
    rows = list(replay.sample_rows(csv_file, "ssh-bruteforce", 50, 42))
    assert len(rows) == 50
    assert {label for label, _ in rows} == {"SSH-Bruteforce"}
    assert all(int(row["Dst Port"]) % 3 == 0 for _, row in rows)


def test_sample_returns_labels_with_the_rows_and_skips_header_repeats(replay, csv_file):
    rows = list(replay.sample_rows(csv_file, None, 1000, 42))  # more than the file holds: every data row
    assert len(rows) == 600
    assert sorted(int(row["Dst Port"]) for _, row in rows) == list(range(600))
    assert all(label == str(row["Label"]) and label != "Label" for label, row in rows)
    assert sum(label == "Benign" for label, _ in rows) == 400


WIDE_HEADER = "Flow ID,Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Flow Duration,Tot Fwd Pkts,Label"


@pytest.fixture()
def wide_csv(tmp_path):
    """The layout of the 20-02-2018 file: Flow ID, Src IP, Src Port and Dst IP before the features."""
    lines = [WIDE_HEADER]
    for i in range(40):
        attack = i % 2 == 0
        src = f"18.219.9.{i}" if attack else f"172.31.69.{i}"
        dst = "172.31.69.25" if attack else "8.8.8.8"
        label = "DDoS attacks-LOIC-HTTP" if attack else "Benign"
        flow_id = f"{src}-{dst}-{50000 + i}-80-6"
        lines.append(f"{flow_id},{src},{50000 + i},{dst},80,6,20/02/2018 10:12:{i:02d},{i * 1000},3,{label}")
    path = tmp_path / "wide.csv"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def records(replay, rows, limit=0):
    return list(
        replay.flow_records(
            rows, sensor_id="replay", src_ip=replay.LAB_ATTACKER, dst_ip=replay.LAB_VICTIM, limit=limit
        )
    )


def test_flows_carry_the_addresses_of_the_csv_when_it_has_them(replay, wide_csv):
    out = records(replay, replay.iter_rows(wide_csv, None))
    assert len(out) == 40 and all(real for _, _, real in out)
    for i, (label, record, _) in enumerate(out):
        attack = i % 2 == 0
        assert label == ("DDoS attacks-LOIC-HTTP" if attack else "Benign")
        assert record["src_ip"] == (f"18.219.9.{i}" if attack else f"172.31.69.{i}")
        assert record["src_port"] == 50000 + i
        assert record["dst_ip"] == ("172.31.69.25" if attack else "8.8.8.8")
        assert (record["dst_port"], record["protocol"]) == (80, "tcp")
        assert replay.LAB_ATTACKER not in (record["src_ip"], record["dst_ip"])
        # the identifier columns are not features: the model never sees an address
        assert set(record["features"]) == {"Dst Port", "Protocol", "Flow Duration", "Tot Fwd Pkts"}
        assert record["flow_id"].startswith("replay-") and record["flow_id"].endswith(f"-{i}")


def test_a_sample_of_a_file_with_addresses_keeps_them(replay, wide_csv):
    out = records(replay, replay.sample_rows(wide_csv, "DDoS attacks-LOIC-HTTP", 10, 42))
    assert len(out) == 10
    for label, record, real in out:
        assert real and label == "DDoS attacks-LOIC-HTTP"
        assert record["src_ip"].startswith("18.219.9.") and record["dst_ip"] == "172.31.69.25"
        assert record["src_port"] == 50000 + int(record["src_ip"].rsplit(".", 1)[1])  # of the same row


def test_flows_of_a_file_without_addresses_get_the_lab_addresses(replay, csv_file):
    out = records(replay, replay.iter_rows(csv_file, None), limit=25)
    assert len(out) == 25  # --limit
    for _, record, real in out:
        assert real is False
        assert (record["src_ip"], record["dst_ip"]) == (replay.LAB_ATTACKER, replay.LAB_VICTIM)
        assert record["src_port"] == 0


def test_a_row_with_an_empty_address_gets_the_lab_addresses(replay, tmp_path):
    path = tmp_path / "gaps.csv"
    path.write_text(
        WIDE_HEADER + "\n"
        "a,10.0.0.1,4000,10.0.0.2,80,6,20/02/2018 10:12:00,10,3,Benign\n"
        "b,,4001,10.0.0.2,80,6,20/02/2018 10:12:01,10,3,Benign\n",
        encoding="utf-8",
    )
    first, second = records(replay, replay.iter_rows(str(path), None))
    assert first[2] is True and first[1]["src_ip"] == "10.0.0.1"
    assert second[2] is False and second[1]["src_ip"] == replay.LAB_ATTACKER
    assert second[1]["dst_ip"] == "10.0.0.2"  # the address the row does have is kept
