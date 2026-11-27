import numpy as np
import pandas as pd
import pytest

from mlcommon import CLASS_ORDER
from prepare_dataset import ClassSampler, clean_chunk, map_label

DATASET_LABELS = [
    ("Benign", "benign"),
    ("DoS attacks-Hulk", "dos"),
    ("DoS attacks-SlowHTTPTest", "dos"),
    ("DoS attacks-GoldenEye", "dos"),
    ("DoS attacks-Slowloris", "dos"),
    ("DDOS attack-HOIC", "ddos"),
    ("DDOS attack-LOIC-UDP", "ddos"),
    ("DDoS attacks-LOIC-HTTP", "ddos"),
    ("FTP-BruteForce", "brute_force"),
    ("SSH-Bruteforce", "brute_force"),
    ("Brute Force -Web", "web_attack"),
    ("Brute Force -XSS", "web_attack"),
    ("SQL Injection", "web_attack"),
    ("Bot", "botnet"),
    ("Infilteration", "infiltration"),
]


@pytest.mark.parametrize(("label", "attack_type"), DATASET_LABELS)
def test_dataset_labels_map_to_the_attack_type_enum(label, attack_type):
    assert map_label(label) == attack_type
    assert attack_type in CLASS_ORDER


def test_mapping_ignores_case_and_surrounding_spaces():
    assert map_label("  benign ") == "benign"
    assert map_label("BOT") == "botnet"
    assert map_label("dos ATTACKS-hulk") == "dos"
    assert map_label("Brute  Force   -Web") == "web_attack"


@pytest.mark.parametrize("label", ["Label", "Heartbleed", "PortScan", "DoS", "", "nan", None, 3.5])
def test_unknown_labels_are_not_mapped(label):
    assert map_label(label) is None


def text_chunk() -> pd.DataFrame:
    """A chunk as pandas reads it when a header row is repeated inside the file: every cell is text."""
    return pd.DataFrame(
        {
            "Flow ID": ["a", "Flow ID", "b", "c", "d"],
            "Src IP": ["10.0.0.1", "Src IP", "10.0.0.2", "10.0.0.3", "10.0.0.4"],
            "Src Port": ["51322", "Src Port", "51323", "51324", "51325"],
            "Dst IP": ["10.0.0.9", "Dst IP", "10.0.0.9", "10.0.0.9", "10.0.0.9"],
            "Dst Port": ["80", "Dst Port", "443", "22", "53"],
            "Protocol": ["6", "Protocol", "6", "6", "17"],
            "Timestamp": ["14/02/2018 08:31:01", "Timestamp", "14/02/2018 08:31:02", "x", "y"],
            "Flow Duration": ["1000", "Flow Duration", "2000", "abc", "3000"],
            "Flow Byts/s": ["Infinity", "Flow Byts/s", "NaN", "12.5", "7"],
            "Label": ["Benign", "Label", "DoS attacks-Hulk", "SSH-Bruteforce", "Heartbleed"],
        }
    )


def test_clean_chunk_drops_header_repeats_and_unknown_labels():
    cleaned = clean_chunk(text_chunk())
    assert cleaned.attack_type.tolist() == ["benign", "dos", "brute_force"]
    assert cleaned.header_rows == 1
    assert dict(cleaned.unknown_labels) == {"Heartbleed": 1}
    assert dict(cleaned.dataset_labels) == {"Benign": 1, "DoS attacks-Hulk": 1, "SSH-Bruteforce": 1}


def test_clean_chunk_drops_identifier_columns_and_keeps_port_and_protocol():
    cleaned = clean_chunk(text_chunk())
    assert cleaned.feature_names == ["Dst Port", "Protocol", "Flow Duration", "Flow Byts/s"]


def test_clean_chunk_makes_every_value_a_finite_number():
    cleaned = clean_chunk(text_chunk())
    assert cleaned.values.dtype == np.float32
    # 'Infinity', 'NaN' and text in a numeric column become 0
    assert cleaned.values.tolist() == [
        [80.0, 6.0, 1000.0, 0.0],
        [443.0, 6.0, 2000.0, 0.0],
        [22.0, 6.0, 0.0, 12.5],
    ]


def test_clean_chunk_handles_numeric_columns_with_inf_and_nan():
    chunk = pd.DataFrame(
        {
            "Dst Port": [80, 443],
            "Flow Byts/s": [np.inf, 5.5],
            "Flow Pkts/s": [np.nan, -np.inf],
            "Label": ["Bot", " Benign "],
        }
    )
    cleaned = clean_chunk(chunk)
    assert cleaned.values.tolist() == [[80.0, 0.0, 0.0], [443.0, 5.5, 0.0]]
    assert cleaned.attack_type.tolist() == ["botnet", "benign"]


def test_clean_chunk_follows_a_given_feature_order():
    chunk = pd.DataFrame({" Dst Port ": [80], "Extra": [1], "Protocol": [6], "Label": ["Benign"]})
    cleaned = clean_chunk(chunk, ["Protocol", "Flow Duration", "Dst Port"])
    assert cleaned.feature_names == ["Protocol", "Flow Duration", "Dst Port"]
    assert cleaned.values.tolist() == [[6.0, 0.0, 80.0]]  # a column the file lacks is 0


def test_clean_chunk_needs_a_label_column():
    with pytest.raises(ValueError):
        clean_chunk(pd.DataFrame({"Dst Port": [80]}))


def sample(cap: int, seed: int = 0) -> ClassSampler:
    sampler = ClassSampler(cap, np.random.default_rng(seed))
    for start in range(0, 1000, 100):  # ten chunks of 100 rows; the row value is its index
        sampler.add("benign", np.arange(start, start + 100, dtype=np.float32).reshape(-1, 1))
    sampler.add("botnet", np.arange(30, dtype=np.float32).reshape(-1, 1))
    return sampler


def test_sampler_caps_rows_per_class():
    sampler = sample(cap=200)
    assert sampler.seen == {"benign": 1000, "botnet": 30}
    assert len(sampler.kept("benign")) == 200
    assert len(sampler.kept("botnet")) == 30
    kept = sampler.kept("benign")[:, 0]
    assert len(set(kept.tolist())) == 200  # no row twice
    assert kept.max() > 500  # rows of later chunks are sampled too
    assert sampler.labels() == ["benign", "botnet"]


def test_sampler_is_repeatable():
    first, second = sample(cap=200, seed=42), sample(cap=200, seed=42)
    assert sorted(first.kept("benign")[:, 0].tolist()) == sorted(second.kept("benign")[:, 0].tolist())


def test_sampler_without_cap_keeps_every_row():
    sampler = sample(cap=0)
    assert sampler.kept("benign")[:, 0].tolist() == list(range(1000))
