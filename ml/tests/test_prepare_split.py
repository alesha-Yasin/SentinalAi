"""Excluded shortcut features, the dataset label kept per row and the three split modes."""

import json
import sys

import numpy as np
import pandas as pd
import pytest

import prepare_dataset
from mlcommon import load_dataset_labels, load_split, read_feature_list
from prepare_dataset import (
    EXCLUDED_FEATURES,
    LABEL_CODE,
    LABEL_ORDINAL,
    POSITION,
    ClassSampler,
    clean_chunk,
    collect,
    split_rows,
)

COLUMNS = ["Dst Port", "Protocol", "Timestamp", "Flow Duration", "Fwd Seg Size Min", "Init Fwd Win Byts"]
COLUMNS += ["Init Bwd Win Byts", "Fwd Header Len", "Bwd Header Len", "Tot Fwd Pkts", "Label"]


def test_the_shortcut_features_excluded_by_default():
    assert EXCLUDED_FEATURES == (
        "Dst Port",
        "Fwd Seg Size Min",
        "Init Fwd Win Byts",
        "Init Bwd Win Byts",
        "Fwd Header Len",
        "Bwd Header Len",
    )


def frame(labels: list[str], start: int = 0) -> pd.DataFrame:
    """One row per label; `Flow Duration` is the row number so rows can be told apart."""
    n = len(labels)
    data = {name: np.full(n, 7) for name in COLUMNS if name not in ("Timestamp", "Label")}
    data["Flow Duration"] = np.arange(start, start + n)
    data["Timestamp"] = "14/02/2018 08:31:01"
    data["Label"] = labels
    return pd.DataFrame(data)[COLUMNS]


def test_clean_chunk_leaves_excluded_features_out():
    chunk = frame(["Benign", "FTP-BruteForce"])
    assert clean_chunk(chunk, excluded=EXCLUDED_FEATURES).feature_names == [
        "Protocol",
        "Flow Duration",
        "Tot Fwd Pkts",
    ]
    assert "Dst Port" in clean_chunk(chunk).feature_names  # nothing is excluded unless asked


def test_clean_chunk_returns_the_dataset_label_of_every_kept_row():
    cleaned = clean_chunk(frame(["Benign", "Heartbleed", " SSH-Bruteforce ", "FTP-BruteForce"]))
    assert cleaned.raw_labels.tolist() == ["Benign", "SSH-Bruteforce", "FTP-BruteForce"]
    assert cleaned.attack_type.tolist() == ["benign", "brute_force", "brute_force"]
    assert cleaned.values[:, cleaned.feature_names.index("Flow Duration")].tolist() == [0.0, 2.0, 3.0]


def test_sampler_keeps_the_bookkeeping_with_its_row():
    sampler = ClassSampler(150, np.random.default_rng(0))
    for start in range(0, 1000, 100):
        ids = np.arange(start, start + 100)
        sampler.add("benign", ids.astype(np.float32).reshape(-1, 1), np.column_stack([ids, ids * 2]))
    rows, extras = sampler.kept("benign"), sampler.extras("benign")
    assert len(rows) == len(extras) == 150
    assert rows[:, 0].tolist() == extras[:, 0].tolist()
    assert (extras[:, 1] == extras[:, 0] * 2).all()

    unlimited = ClassSampler(0, np.random.default_rng(0))
    unlimited.add("benign", np.zeros((3, 1), dtype=np.float32), np.arange(3).reshape(-1, 1))
    unlimited.add("benign", np.zeros((2, 1), dtype=np.float32), np.arange(3, 5).reshape(-1, 1))
    assert unlimited.extras("benign")[:, 0].tolist() == [0, 1, 2, 3, 4]


@pytest.fixture()
def dataset(tmp_path, monkeypatch):
    """Two CSV files: attacks early, benign traffic throughout (as in the 14-02-2018 capture)."""
    source = tmp_path / "data" / "toy"
    source.mkdir(parents=True)
    first = ["FTP-BruteForce"] * 60 + ["Benign"] * 20 + ["SSH-Bruteforce"] * 40 + ["Heartbleed"] * 3
    second = ["Benign"] * 80
    frame(first, 0).to_csv(source / "day1.csv", index=False)
    frame(second, len(first)).to_csv(source / "day2.csv", index=False)
    monkeypatch.setattr(prepare_dataset, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(prepare_dataset, "PROCESSED_DIR", tmp_path / "processed")
    return tmp_path


def test_collect_tags_every_row_with_its_position_and_label(dataset):
    data = collect(sorted((dataset / "data" / "toy").glob("*.csv")), 0, EXCLUDED_FEATURES)
    assert data.total_rows == 200  # the three rows with an unknown label are not counted
    assert dict(data.dataset_labels) == {"FTP-BruteForce": 60, "Benign": 100, "SSH-Bruteforce": 40}
    assert dict(data.unknown_labels) == {"Heartbleed": 3}
    assert data.feature_names == ["Protocol", "Flow Duration", "Tot Fwd Pkts"]

    extras = data.sampler.extras("benign")
    assert extras[:, POSITION].tolist() == list(range(60, 80)) + list(range(120, 200))
    assert extras[:, LABEL_ORDINAL].tolist() == list(range(100))
    brute = data.sampler.extras("brute_force")
    names = [data.label_names[code] for code in brute[:, LABEL_CODE]]
    assert names == ["FTP-BruteForce"] * 60 + ["SSH-Bruteforce"] * 40
    assert brute[:, LABEL_ORDINAL].tolist() == list(range(60)) + list(range(40))
    assert brute[:, POSITION].tolist() == list(range(60)) + list(range(80, 120))


def toy_rows():
    """200 rows in file order: 60 FTP, 20 benign, 40 SSH, 80 benign (label codes 0, 1, 2)."""
    codes = np.array([0] * 60 + [1] * 20 + [2] * 40 + [1] * 80)
    extras = np.zeros((200, 3), dtype=np.int64)
    extras[:, POSITION] = np.arange(200)
    extras[:, LABEL_CODE] = codes
    for code in range(3):
        extras[codes == code, LABEL_ORDINAL] = np.arange(int((codes == code).sum()))
    target = np.where(codes == 1, "benign", "brute_force").astype(object)
    return target, extras, np.array([60, 100, 40])


def test_random_split_is_stratified():
    target, extras, totals = toy_rows()
    train, test = split_rows("random", target, extras, 200, totals)
    assert len(train) == 160 and len(test) == 40
    assert sorted(np.concatenate([train, test]).tolist()) == list(range(200))
    assert (target[test] == "benign").sum() == 20 and (target[test] == "brute_force").sum() == 20


def test_time_split_cuts_the_file_order_once():
    target, extras, totals = toy_rows()
    train, test = split_rows("time", target, extras, 200, totals)
    assert train.tolist() == list(range(160)) and test.tolist() == list(range(160, 200))
    # every attack row sits before the cut: the test part has no attack rows
    assert set(target[test].tolist()) == {"benign"}


def test_time_per_label_split_cuts_inside_every_dataset_label():
    target, extras, totals = toy_rows()
    train, test = split_rows("time-per-label", target, extras, 200, totals)
    held_out = {
        code: extras[test][extras[test, LABEL_CODE] == code, LABEL_ORDINAL].tolist() for code in range(3)
    }
    assert held_out == {0: list(range(48, 60)), 1: list(range(80, 100)), 2: list(range(32, 40))}
    assert len(train) == 160 and len(test) == 40
    # the cut uses the size of the label in the files, also when only a sample of its rows is kept
    sampled = extras[::2]
    _, test_sampled = split_rows("time-per-label", target[::2], sampled, 200, totals)
    assert (sampled[test_sampled, LABEL_ORDINAL] >= 0.8 * totals[sampled[test_sampled, LABEL_CODE]]).all()


def test_unknown_split_mode_is_rejected():
    target, extras, totals = toy_rows()
    with pytest.raises(ValueError):
        split_rows("by-day", target, extras, 200, totals)


def run_prepare(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["prepare_dataset.py", "--dataset", "toy", *args])
    prepare_dataset.main()


def test_prepare_records_the_excluded_features_and_the_split(dataset, monkeypatch):
    run_prepare(monkeypatch)
    processed = dataset / "processed"
    meta = json.loads((processed / "feature_list.json").read_text())
    assert meta == {
        "features": ["Protocol", "Flow Duration", "Tot Fwd Pkts"],
        "excluded_features": list(EXCLUDED_FEATURES),
        "split": "random",
        "dataset": "toy",
        "files": ["day1.csv", "day2.csv"],
        "excluded_classes": ["infiltration"],
        # the class configuration of the final model, see test_class_configuration.py
        "merged_classes": {"ddos": "dos"},
        "excluded_labels": ["DoS attacks-SlowHTTPTest"],
        "benign_sampling": "per-file",
        "drop_conflicts": False,  # off by default; --drop-conflicts turns it on
        "conflicting_training_rows": {},
    }
    assert read_feature_list(processed)["features"] == meta["features"]
    x_train, y_train = load_split("train", processed)
    x_test, _ = load_split("test", processed)
    assert list(x_train.columns) == meta["features"]
    assert len(x_train) == 160 and len(x_test) == 40
    labels = load_dataset_labels("train", processed)
    assert set(labels) == {"Benign", "FTP-BruteForce", "SSH-Bruteforce"}
    assert ((labels == "Benign") == (y_train == "benign")).all()


def test_keep_shortcuts_keeps_every_feature(dataset, monkeypatch):
    run_prepare(monkeypatch, "--keep-shortcuts")
    meta = read_feature_list(dataset / "processed")
    assert meta["excluded_features"] == []
    assert set(EXCLUDED_FEATURES) <= set(meta["features"])


def test_prepare_with_the_time_split_holds_out_the_end_of_the_files(dataset, monkeypatch):
    run_prepare(monkeypatch, "--split", "time")
    processed = dataset / "processed"
    assert read_feature_list(processed)["split"] == "time"
    x_train, _ = load_split("train", processed)
    x_test, y_test = load_split("test", processed)
    # 200 labelled rows: the first 160 in file order train (the three unknown rows 120-122 are skipped)
    assert sorted(x_train["Flow Duration"].tolist()) == [float(i) for i in [*range(120), *range(123, 163)]]
    assert sorted(x_test["Flow Duration"].tolist()) == [float(i) for i in range(163, 203)]
    assert set(y_test) == {"benign"}
    assert set(load_dataset_labels("test", processed)) == {"Benign"}


def test_files_selects_the_capture_days_to_prepare(dataset, monkeypatch):
    run_prepare(monkeypatch, "--files", "day2*")
    processed = dataset / "processed"
    assert read_feature_list(processed)["files"] == ["day2.csv"]
    x_train, y_train = load_split("train", processed)
    x_test, y_test = load_split("test", processed)
    assert len(x_train) + len(x_test) == 80  # the second file holds 80 benign rows
    assert set(y_train) | set(y_test) == {"benign"}
    assert min(x_train["Flow Duration"].min(), x_test["Flow Duration"].min()) >= 123


def test_files_without_a_match_stops_with_a_message(dataset, monkeypatch):
    with pytest.raises(SystemExit, match="no CSV files matching"):
        run_prepare(monkeypatch, "--files", "friday*")


def test_sampler_keeps_a_small_class_whole_and_caps_a_large_one():
    sampler = ClassSampler(100, np.random.default_rng(1), keep_all_below=500)
    plain = ClassSampler(100, np.random.default_rng(1))
    for start in range(0, 1000, 250):
        ids = np.arange(start, start + 250)
        sampler.add("benign", ids.astype(np.float32).reshape(-1, 1), ids.reshape(-1, 1))
        plain.add("benign", ids.astype(np.float32).reshape(-1, 1), ids.reshape(-1, 1))
    for start in range(0, 300, 100):
        ids = np.arange(start, start + 100)
        sampler.add("web_attack", ids.astype(np.float32).reshape(-1, 1), ids.reshape(-1, 1))
    # 300 rows is below the limit: all of them stay although the cap is 100
    assert sorted(sampler.kept("web_attack")[:, 0].tolist()) == list(range(300))
    assert sorted(sampler.extras("web_attack")[:, 0].tolist()) == list(range(300))
    # the large class is cut to the cap, to the same rows as without the rule
    assert len(sampler.kept("benign")) == len(sampler.extras("benign")) == 100
    assert sorted(sampler.kept("benign")[:, 0].tolist()) == sorted(plain.kept("benign")[:, 0].tolist())
    assert sampler.kept("benign")[:, 0].tolist() == sampler.extras("benign")[:, 0].tolist()


def labelled_rows(sizes: dict[int, int], classes: dict[int, str]):
    """Rows of several dataset labels: {label code: rows} with the class of each code."""
    codes = np.concatenate([np.full(n, code) for code, n in sizes.items()])
    extras = np.zeros((len(codes), 3), dtype=np.int64)
    extras[:, POSITION] = np.arange(len(codes))
    extras[:, LABEL_CODE] = codes
    target = np.array([classes[code] for code in codes], dtype=object)
    totals = np.array([sizes[code] for code in sorted(sizes)])
    return target, extras, totals


def test_random_split_puts_every_dataset_label_in_both_parts():
    # web_attack is one class with three labels of very different size, as in the 22-02-2018 capture
    sizes = {0: 1000, 1: 250, 2: 80, 3: 35, 4: 1}
    classes = {0: "benign", 1: "web_attack", 2: "web_attack", 3: "web_attack", 4: "web_attack"}
    target, extras, totals = labelled_rows(sizes, classes)
    train, test = split_rows("random", target, extras, len(target), totals)
    assert sorted(np.concatenate([train, test]).tolist()) == list(range(len(target)))
    in_test = {code: int((extras[test, LABEL_CODE] == code).sum()) for code in sizes}
    assert in_test == {0: 200, 1: 50, 2: 16, 3: 7, 4: 0}  # 20% of every label; a single row trains
    assert int((extras[train, LABEL_CODE] == 4).sum()) == 1


def test_random_per_class_split_ignores_the_dataset_labels():
    sizes = {0: 1000, 1: 250, 2: 80, 3: 35, 4: 1}
    classes = {0: "benign", 1: "web_attack", 2: "web_attack", 3: "web_attack", 4: "web_attack"}
    target, extras, totals = labelled_rows(sizes, classes)
    train, test = split_rows("random-per-class", target, extras, len(target), totals)
    assert len(test) == 274 and len(train) + len(test) == len(target)  # 20% of 1366 rows, rounded up
    assert abs(int((target[test] == "benign").sum()) - 200) <= 1
    assert abs(int((target[test] == "web_attack").sum()) - 73) <= 1


def test_exclude_files_leaves_a_capture_day_out(dataset, monkeypatch):
    run_prepare(monkeypatch, "--exclude-files", "day1*")
    processed = dataset / "processed"
    assert read_feature_list(processed)["files"] == ["day2.csv"]
    assert set(load_split("train", processed)[1]) == {"benign"}
    with pytest.raises(SystemExit, match="no CSV files"):
        run_prepare(monkeypatch, "--exclude-files", "day*")


def test_exclude_class_leaves_an_attack_class_out(dataset, monkeypatch, capsys):
    run_prepare(monkeypatch, "--exclude-class", "brute_force")
    processed = dataset / "processed"
    meta = read_feature_list(processed)
    # the class is added to the classes that are left out by default
    assert meta["excluded_classes"] == ["infiltration", "brute_force"]
    assert meta["files"] == ["day1.csv", "day2.csv"]
    _, y_train = load_split("train", processed)
    _, y_test = load_split("test", processed)
    assert set(y_train) | set(y_test) == {"benign"}
    assert len(y_train) + len(y_test) == 100  # the benign rows of both files
    out = capsys.readouterr().out
    assert "excluded classes: infiltration, brute_force" in out
    assert "rows left out: FTP-BruteForce (60), SSH-Bruteforce (40)" in out
    with pytest.raises(SystemExit):
        run_prepare(monkeypatch, "--exclude-class", "benign")


def test_a_small_class_is_not_sampled_down(dataset, monkeypatch):
    processed = dataset / "processed"

    def prepared() -> pd.DataFrame:
        return pd.concat([pd.read_parquet(processed / f"{name}.parquet") for name in ("train", "test")])

    def kept() -> dict[str, int]:
        """Rows per class in the two parts together."""
        return prepared()["attack_type"].value_counts().to_dict()

    # both classes of the toy data have 100 rows; with one sample of benign rows over all files
    # the rule holds for every class
    monkeypatch.setattr(prepare_dataset, "KEEP_ALL_BELOW", 150)
    run_prepare(monkeypatch, "--max-per-class", "30", "--pooled-benign")
    assert kept() == {"benign": 100, "brute_force": 100}
    monkeypatch.setattr(prepare_dataset, "KEEP_ALL_BELOW", 50)
    run_prepare(monkeypatch, "--max-per-class", "30", "--pooled-benign")
    assert kept() == {"benign": 30, "brute_force": 30}

    # sampled per file, which is the default, the rule does not hold for benign: each of the two
    # files gives 30 // 2 rows although the class is below the limit; an attack class is kept whole
    monkeypatch.setattr(prepare_dataset, "KEEP_ALL_BELOW", 150)
    run_prepare(monkeypatch, "--max-per-class", "30")
    assert kept() == {"benign": 30, "brute_force": 100}
    rows = prepared()
    benign = rows.loc[rows["attack_type"] == "benign", "Flow Duration"]
    # day1.csv holds the benign rows 60-79, day2.csv the benign rows 123-202
    assert int((benign < 123).sum()) == 15 and int((benign >= 123).sum()) == 15


def test_default_split_keeps_every_dataset_label_in_the_test_part(dataset, monkeypatch):
    run_prepare(monkeypatch)
    processed = dataset / "processed"
    test_labels = load_dataset_labels("test", processed).value_counts().to_dict()
    assert test_labels == {"Benign": 20, "FTP-BruteForce": 12, "SSH-Bruteforce": 8}


def test_several_file_patterns_select_and_leave_out_capture_days(dataset, monkeypatch):
    extra = dataset / "data" / "toy" / "day3.csv"
    frame(["Benign"] * 30 + ["Bot"] * 30, 300).to_csv(extra, index=False)
    (dataset / "data" / "toy" / "notes.txt").write_text("not a capture file")
    processed = dataset / "processed"

    run_prepare(monkeypatch, "--files", "day3*", "day1*")
    assert read_feature_list(processed)["files"] == ["day1.csv", "day3.csv"]  # in name order

    run_prepare(monkeypatch, "--exclude-files", "day1*", "day2*")
    assert read_feature_list(processed)["files"] == ["day3.csv"]
    _, y_train = load_split("train", processed)
    assert set(y_train) == {"benign", "botnet"}

    run_prepare(monkeypatch, "--files", "day[12]*", "--exclude-files", "day2*")
    assert read_feature_list(processed)["files"] == ["day1.csv"]

    run_prepare(monkeypatch)
    assert read_feature_list(processed)["files"] == ["day1.csv", "day2.csv", "day3.csv"]
    with pytest.raises(SystemExit, match="no CSV files matching"):
        run_prepare(monkeypatch, "--exclude-files", "day*")


def test_identifier_columns_of_a_file_are_not_read(dataset, monkeypatch):
    """The 20-02-2018 layout: Flow ID, Src IP, Src Port and Dst IP in front of the usual columns."""
    source = dataset / "data" / "toy"
    usual = frame(["Benign"] * 40 + ["DDoS attacks-LOIC-HTTP"] * 40, 500)
    wide = usual.copy()
    wide.insert(0, "Dst IP", "172.31.69.25")
    wide.insert(0, "Src Port", np.arange(80) + 50_000)
    wide.insert(0, "Src IP", "18.219.9.1")
    wide.insert(0, "Flow ID", [f"flow-{i}" for i in range(80)])
    wide.to_csv(source / "day3.csv", index=False)

    chunk = next(iter(prepare_dataset.read_chunks(source / "day3.csv")))
    assert list(chunk.columns) == [c for c in COLUMNS if c != "Timestamp"]

    data = collect(sorted(source.glob("*.csv")), 0, EXCLUDED_FEATURES)
    assert data.feature_names == ["Protocol", "Flow Duration", "Tot Fwd Pkts"]  # the same as without them
    assert data.dataset_labels["DDoS attacks-LOIC-HTTP"] == 40
    ddos = data.sampler.kept("ddos")
    assert ddos[:, data.feature_names.index("Flow Duration")].tolist() == [float(i) for i in range(540, 580)]


def test_a_file_is_read_in_chunks_and_the_cap_is_applied_while_reading(dataset, monkeypatch):
    monkeypatch.setattr(prepare_dataset, "CHUNK_ROWS", 16)
    monkeypatch.setattr(prepare_dataset, "KEEP_ALL_BELOW", 0)
    source = dataset / "data" / "toy"
    assert max(len(chunk) for chunk in prepare_dataset.read_chunks(source / "day1.csv")) == 16
    held = []
    add = ClassSampler.add

    def watched(self, label, rows, extras=None):
        add(self, label, rows, extras)
        held.append(sum(len(self.kept(name)) for name in self.labels()))

    monkeypatch.setattr(ClassSampler, "add", watched)
    data = collect(sorted(source.glob("*.csv")), 10, EXCLUDED_FEATURES)
    assert data.total_rows == 200 and len(held) > 10  # many chunks
    assert max(held) <= 20  # never more than the cap per class in memory: 10 benign and 10 brute_force
    assert len(data.sampler.kept("benign")) == len(data.sampler.kept("brute_force")) == 10
