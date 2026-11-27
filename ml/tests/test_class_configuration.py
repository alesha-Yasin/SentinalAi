"""The class configuration of the final model: classes merged and left out, benign rows sampled
per file, training rows marked when their feature vector occurs under more than one class, and
what the training and the evaluation do with all of that."""

import json
from collections import Counter

import numpy as np
import pandas as pd
import pytest
from xgboost import XGBClassifier

import prepare_dataset
from evaluate import csv_report, identical_section, identical_to_training, score_csv
from mlcommon import CONFLICT_COLUMN, DATASET_LABEL_COLUMN, TARGET_COLUMN, load_conflicts, read_feature_list
from prepare_dataset import (
    EXCLUDED_CLASSES,
    EXCLUDED_FEATURES,
    EXCLUDED_LABELS,
    LABEL_CODE,
    MERGED_CLASSES,
    POSITION,
    collect,
    conflicting_rows,
    label_key,
    model_class,
)
from train_xgboost import PARAMS, train

from .test_evaluate import FEATURES as MODEL_FEATURES
from .test_evaluate import rows as rule_rows
from .test_prepare_split import frame, run_prepare

DURATION = "Flow Duration"
FEATURES = ["Protocol", DURATION, "Tot Fwd Pkts"]  # what is left of the toy columns by default
SLOW = "DoS attacks-SlowHTTPTest"
DDOS_LABELS = ["DDOS attack-HOIC", "DDOS attack-LOIC-UDP", "DDoS attacks-LOIC-HTTP"]
OLD_KEYS = ["features", "excluded_features", "split", "dataset", "files", "excluded_classes"]
NEW_KEYS = [
    "merged_classes",
    "excluded_labels",
    "benign_sampling",
    "drop_conflicts",
    "conflicting_training_rows",
]
FIVE_FLAGS = [
    "--keep-ddos",
    "--keep-slowhttptest",
    "--keep-infiltration",
    "--pooled-benign",
    "--keep-conflicts",
]

# Three capture files: {dataset label: the `Flow Duration` of its rows}. The thousands of a
# duration are the file the row comes from, so a row can be traced back to its file and label.
WEEK = {
    "day1.csv": {
        "Benign": range(0, 40),
        "DoS attacks-Hulk": range(100, 120),
        SLOW: range(200, 210),
        "FTP-BruteForce": range(300, 320),
    },
    "day2.csv": {
        "Benign": range(1000, 1006),
        "DDOS attack-HOIC": range(1100, 1110),
        "DDOS attack-LOIC-UDP": range(1200, 1210),
        "DDoS attacks-LOIC-HTTP": range(1300, 1310),
    },
    "day3.csv": {"Benign": range(2000, 2100), "Infilteration": range(2200, 2220)},
}
WEEK_ROWS = 246
BENIGN_PER_FILE = {0: 40, 1: 6, 2: 100}

# One file whose rows share feature vectors between labels. With the time-per-label split the
# first eight rows of every label train and its last two are test rows.
OVERLAP = {
    # 1 is also a training row of FTP-BruteForce; 3 and 4 are also training rows of Infilteration
    "Benign": [1, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    # 20 occurs twice in this class only; 21 and 22 are also training rows of SlowHTTPTest;
    # 2 and 9 are test rows here, 2 is a training row of Benign
    "FTP-BruteForce": [1, 20, 20, 21, 22, 23, 24, 25, 2, 9],
    # 30 is a training row of both labels: one class when ddos is merged into dos
    "DoS attacks-Hulk": [30, 31, 32, 33, 34, 35, 36, 37, 38, 39],
    "DDOS attack-HOIC": [30, 40, 41, 42, 43, 44, 45, 46, 47, 48],
    SLOW: [21, 22, 50, 51, 52, 53, 54, 55, 56, 57],
    "Infilteration": [3, 4, 60, 61, 62, 63, 64, 65, 66, 67],
}


def flows(blocks: dict) -> pd.DataFrame:
    """The rows of one file: {dataset label: the `Flow Duration` of each of its rows}.

    Every other feature has the same value in all rows, so two rows with the same duration have
    the same feature vector.
    """
    data = frame([label for label, durations in blocks.items() for _ in durations])
    data[DURATION] = [duration for durations in blocks.values() for duration in durations]
    return data


@pytest.fixture()
def dataset_root(tmp_path, monkeypatch):
    """An empty dataset folder `toy`; the processed split is written next to it."""
    (tmp_path / "data" / "toy").mkdir(parents=True)
    monkeypatch.setattr(prepare_dataset, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(prepare_dataset, "PROCESSED_DIR", tmp_path / "processed")
    return tmp_path


@pytest.fixture()
def week(dataset_root):
    for name, blocks in WEEK.items():
        flows(blocks).to_csv(dataset_root / "data" / "toy" / name, index=False)
    return dataset_root


@pytest.fixture()
def overlap(dataset_root):
    flows(OVERLAP).to_csv(dataset_root / "data" / "toy" / "day1.csv", index=False)
    return dataset_root


def csv_files(root) -> list:
    return sorted((root / "data" / "toy").glob("*.csv"))


def part(root, name: str) -> pd.DataFrame:
    return pd.read_parquet(root / "processed" / f"{name}.parquet")


def both(root) -> pd.DataFrame:
    """The training rows and the test rows together."""
    return pd.concat([part(root, "train"), part(root, "test")], ignore_index=True)


def meta(root) -> dict:
    return json.loads((root / "processed" / "feature_list.json").read_text())


def durations(rows: pd.DataFrame) -> list[int]:
    return sorted(rows[DURATION].astype(int).tolist())


def classes_by_label(rows: pd.DataFrame) -> dict[str, set]:
    return rows.groupby(DATASET_LABEL_COLUMN)[TARGET_COLUMN].agg(set).to_dict()


def benign_per_file(rows: pd.DataFrame) -> dict[int, int]:
    """Benign rows per file of WEEK (0 = day1.csv)."""
    benign = rows.loc[rows[TARGET_COLUMN] == "benign", DURATION].astype(int)
    return dict(sorted(Counter((benign // 1000).tolist()).items()))


# ---- the configuration and the two label helpers ---------------------------------------------


def test_the_class_configuration_of_the_final_model():
    assert MERGED_CLASSES == {"ddos": "dos"}
    assert EXCLUDED_LABELS == ("DoS attacks-SlowHTTPTest",)
    assert EXCLUDED_CLASSES == ("infiltration",)


def test_label_key_ignores_case_and_extra_spaces():
    assert label_key("  DoS   attacks-SlowHTTPTest ") == "dos attacks-slowhttptest"
    assert label_key("DOS ATTACKS-SLOWHTTPTEST") == label_key(SLOW)
    assert label_key(SLOW) != label_key("DoS attacks-Slowloris")


def test_model_class_is_the_class_of_a_label_after_merging():
    for label in DDOS_LABELS:
        assert model_class(label) == "ddos"
        assert model_class(label, {}) == "ddos"
        assert model_class(label, {"ddos": "dos"}) == "dos"
    assert model_class("DoS attacks-Hulk", {"ddos": "dos"}) == "dos"
    assert model_class(" benign ", {"ddos": "dos"}) == "benign"
    assert model_class("Infilteration", {"ddos": "dos"}) == "infiltration"
    assert model_class("Heartbleed", {"ddos": "dos"}) is None  # a label outside the mapping stays unknown


# ---- a. ddos is merged into dos ----------------------------------------------------------------


def test_ddos_is_merged_into_dos(week, monkeypatch):
    run_prepare(monkeypatch)
    for name in ("train", "test"):
        rows = part(week, name)
        assert "ddos" not in set(rows[TARGET_COLUMN])
        assert set(rows.loc[rows[DATASET_LABEL_COLUMN].isin(DDOS_LABELS), TARGET_COLUMN]) == {"dos"}
    rows = both(week)
    # the column with the dataset label keeps the label the row has in the files
    assert {label: durations(rows[rows[DATASET_LABEL_COLUMN] == label]) for label in DDOS_LABELS} == {
        "DDOS attack-HOIC": list(range(1100, 1110)),
        "DDOS attack-LOIC-UDP": list(range(1200, 1210)),
        "DDoS attacks-LOIC-HTTP": list(range(1300, 1310)),
    }
    in_dos = [*range(100, 120), *range(1100, 1110), *range(1200, 1210), *range(1300, 1310)]
    assert durations(rows[rows[TARGET_COLUMN] == "dos"]) == in_dos  # Hulk and the three ddos labels
    assert meta(week)["merged_classes"] == {"ddos": "dos"}


def test_keep_ddos_keeps_the_class(week, monkeypatch):
    run_prepare(monkeypatch, "--keep-ddos")
    rows = both(week)
    classes = classes_by_label(rows)
    assert {label: classes[label] for label in DDOS_LABELS} == dict.fromkeys(DDOS_LABELS, {"ddos"})
    assert classes["DoS attacks-Hulk"] == {"dos"}
    assert durations(rows[rows[TARGET_COLUMN] == "dos"]) == list(range(100, 120))
    assert meta(week)["merged_classes"] == {}


def test_collect_merges_the_classes_and_keeps_the_dataset_labels(week):
    data = collect(csv_files(week), 0, EXCLUDED_FEATURES, merged={"ddos": "dos"})
    assert data.classes() == ["benign", "dos", "brute_force", "infiltration"]
    assert data.seen("dos") == len(data.kept("dos")) == 60  # Hulk, SlowHTTPTest and the three ddos labels
    labels = Counter(data.label_names[code] for code in data.extras("dos")[:, LABEL_CODE])
    assert labels == {"DoS attacks-Hulk": 20, SLOW: 10, **dict.fromkeys(DDOS_LABELS, 10)}
    assert data.dataset_labels["DDOS attack-HOIC"] == 10

    unmerged = collect(csv_files(week), 0, EXCLUDED_FEATURES)
    assert unmerged.classes() == ["benign", "dos", "ddos", "brute_force", "infiltration"]
    assert (unmerged.seen("dos"), unmerged.seen("ddos")) == (30, 30)


# ---- b. the SlowHTTPTest label is left out ---------------------------------------------------


def test_slowhttptest_rows_are_left_out(week, monkeypatch):
    run_prepare(monkeypatch)
    for name in ("train", "test"):
        rows = part(week, name)
        assert SLOW not in set(rows[DATASET_LABEL_COLUMN])
        assert not rows[DURATION].between(200, 209).any()
    # the other label of the class is not touched
    rows = both(week)
    assert durations(rows[rows[DATASET_LABEL_COLUMN] == "DoS attacks-Hulk"]) == list(range(100, 120))
    assert meta(week)["excluded_labels"] == [SLOW]


def test_keep_slowhttptest_keeps_the_label(week, monkeypatch):
    run_prepare(monkeypatch, "--keep-slowhttptest")
    rows = both(week)
    slow = rows[rows[DATASET_LABEL_COLUMN] == SLOW]
    assert durations(slow) == list(range(200, 210))
    assert set(slow[TARGET_COLUMN]) == {"dos"}
    assert meta(week)["excluded_labels"] == []


# ---- c. the infiltration class is left out ---------------------------------------------------


def excluded_line(out: str) -> str:
    return next(line for line in out.splitlines() if line.startswith("excluded classes: "))


def test_infiltration_is_left_out(week, monkeypatch, capsys):
    run_prepare(monkeypatch)
    for name in ("train", "test"):
        rows = part(week, name)
        assert "infiltration" not in set(rows[TARGET_COLUMN])
        assert "Infilteration" not in set(rows[DATASET_LABEL_COLUMN])
        assert not rows[DURATION].between(2200, 2219).any()
    assert len(both(week)) == WEEK_ROWS - 10 - 20  # every other row of the files is there
    assert meta(week)["excluded_classes"] == ["infiltration"]
    line = excluded_line(capsys.readouterr().out)
    assert "infiltration" in line and SLOW in line
    assert line.endswith(" - rows left out: DoS attacks-SlowHTTPTest (10), Infilteration (20)")


def test_keep_infiltration_keeps_the_class(week, monkeypatch, capsys):
    run_prepare(monkeypatch, "--keep-infiltration")
    rows = both(week)
    kept = rows[rows[TARGET_COLUMN] == "infiltration"]
    assert durations(kept) == list(range(2200, 2220))
    assert set(kept[DATASET_LABEL_COLUMN]) == {"Infilteration"}
    assert meta(week)["excluded_classes"] == []
    assert excluded_line(capsys.readouterr().out).endswith(" - rows left out: DoS attacks-SlowHTTPTest (10)")


def test_exclude_class_adds_to_the_classes_left_out(week, monkeypatch, capsys):
    run_prepare(monkeypatch, "--exclude-class", "brute_force")
    assert meta(week)["excluded_classes"] == ["infiltration", "brute_force"]
    assert set(both(week)[TARGET_COLUMN]) == {"benign", "dos"}
    line = excluded_line(capsys.readouterr().out)
    assert line.endswith(
        " - rows left out: DoS attacks-SlowHTTPTest (10), FTP-BruteForce (20), Infilteration (20)"
    )

    run_prepare(monkeypatch, "--keep-infiltration", "--exclude-class", "brute_force")
    assert meta(week)["excluded_classes"] == ["brute_force"]
    assert set(both(week)[TARGET_COLUMN]) == {"benign", "dos", "infiltration"}


def test_exclude_class_leaves_out_the_merged_class_as_a_whole(week, monkeypatch):
    # dos and ddos are one class: leaving `dos` out leaves the ddos labels out too
    run_prepare(monkeypatch, "--exclude-class", "dos")
    assert "dos" not in set(both(week)[TARGET_COLUMN])
    assert not [label for label in set(both(week)["dataset_label"]) if "dos" in label.lower()]
    # leaving `ddos` out removes the ddos labels only: the other dos labels stay
    run_prepare(monkeypatch, "--exclude-class", "ddos")
    labels = set(both(week)["dataset_label"])
    assert "dos" in set(both(week)[TARGET_COLUMN])
    assert not [label for label in labels if label.lower().startswith("ddos")]


def test_collect_leaves_classes_and_labels_out_as_if_they_were_not_in_the_files(week):
    # the label is compared without case and extra spaces
    data = collect(csv_files(week), 0, EXCLUDED_FEATURES, ("infiltration",), ("dos  ATTACKS-slowhttptest",))
    assert dict(data.excluded_class_rows) == {SLOW: 10, "Infilteration": 20}
    assert data.classes() == ["benign", "dos", "ddos", "brute_force"]
    assert data.total_rows == WEEK_ROWS - 30
    assert SLOW not in data.dataset_labels and "Infilteration" not in data.dataset_labels
    assert SLOW not in data.label_names and "Infilteration" not in data.label_names
    assert data.seen("dos") == 20
    # the positions count the rows that are left
    positions = np.concatenate([data.extras(name)[:, POSITION] for name in data.classes()])
    assert sorted(positions.tolist()) == list(range(WEEK_ROWS - 30))

    everything = collect(csv_files(week), 0, EXCLUDED_FEATURES)
    assert not everything.excluded_class_rows and everything.total_rows == WEEK_ROWS


# ---- d. benign rows are sampled per file -----------------------------------------------------


@pytest.mark.parametrize(
    ("max_per_class", "expected"),
    [
        (30, {0: 10, 1: 6, 2: 10}),  # 30 // 3 from every file; day2.csv has six benign rows: all of them
        (50, {0: 16, 1: 6, 2: 16}),
        (200, {0: 40, 1: 6, 2: 66}),
        (0, BENIGN_PER_FILE),  # no cap
    ],
)
def test_every_file_gives_the_same_number_of_benign_rows(week, monkeypatch, max_per_class, expected):
    run_prepare(monkeypatch, "--max-per-class", str(max_per_class))
    rows = both(week)
    assert benign_per_file(rows) == expected
    assert set(range(1000, 1006)) <= set(durations(rows[rows[TARGET_COLUMN] == "benign"]))
    assert meta(week)["benign_sampling"] == "per-file"
    # the benign class has 146 rows, fewer than KEEP_ALL_BELOW: it is sampled all the same, and only
    # an attack class below that limit is kept whole
    assert prepare_dataset.KEEP_ALL_BELOW > sum(BENIGN_PER_FILE.values())
    attacks = rows.loc[rows[TARGET_COLUMN] != "benign", TARGET_COLUMN].value_counts().to_dict()
    assert attacks == {"dos": 50, "brute_force": 20}


def test_a_cap_below_the_number_of_files_does_not_keep_every_benign_row(week, monkeypatch):
    # three files: 2 // 3 is 0, which would mean "no cap"; every file gives one benign row instead
    run_prepare(monkeypatch, "--max-per-class", "2")
    assert set(benign_per_file(both(week)).values()) == {1}
    assert sum(benign_per_file(both(week)).values()) == 3


def test_the_benign_sample_is_the_same_in_every_run(week, monkeypatch):
    run_prepare(monkeypatch, "--max-per-class", "30")
    first = part(week, "train"), part(week, "test")
    run_prepare(monkeypatch, "--max-per-class", "30")
    pd.testing.assert_frame_equal(part(week, "train"), first[0])
    pd.testing.assert_frame_equal(part(week, "test"), first[1])
    # and it is a sample: not simply the first ten benign rows of a file
    benign = both(week)
    benign = durations(benign[benign[TARGET_COLUMN] == "benign"])
    assert [d for d in benign if d < 1000] != list(range(10))


def test_collect_samples_the_benign_rows_per_file(week):
    files = csv_files(week)
    data = collect(files, 30, EXCLUDED_FEATURES, benign_per_file=True)
    assert data.classes() == ["benign", "dos", "ddos", "brute_force", "infiltration"]
    assert "benign" not in data.sampler.labels()  # the benign rows are held per file
    assert data.seen("benign") == 146  # the benign rows of the files, not the rows kept
    kept, extras = data.kept("benign"), data.extras("benign")
    assert len(kept) == len(extras) == 26
    sampled = kept[:, data.feature_names.index(DURATION)].astype(int)
    assert (sampled // 1000).tolist() == [0] * 10 + [1] * 6 + [2] * 10  # in the order of the files
    # the bookkeeping stays with its row: the position of a row among the rows of the files
    in_file_order = pd.concat([pd.read_csv(path) for path in files])[DURATION].to_numpy()
    assert in_file_order[extras[:, POSITION]].tolist() == sampled.tolist()
    assert {data.label_names[code] for code in extras[:, LABEL_CODE]} == {"Benign"}
    # the other classes are sampled as before
    assert (data.seen("dos"), len(data.kept("dos")), len(data.extras("dos"))) == (30, 30, 30)

    again = collect(files, 30, EXCLUDED_FEATURES, benign_per_file=True)
    assert again.kept("benign").tolist() == kept.tolist()

    pooled = collect(files, 30, EXCLUDED_FEATURES)
    assert pooled.benign_by_file is None and "benign" in pooled.sampler.labels()
    assert pooled.seen("benign") == len(pooled.kept("benign")) == 146  # below KEEP_ALL_BELOW: kept whole


def test_pooled_benign_takes_one_sample_over_all_files(week, monkeypatch):
    # 146 benign rows are fewer than KEEP_ALL_BELOW: the class is kept whole, whatever the cap
    run_prepare(monkeypatch, "--max-per-class", "30", "--pooled-benign")
    assert benign_per_file(both(week)) == BENIGN_PER_FILE
    assert meta(week)["benign_sampling"] == "pooled"

    monkeypatch.setattr(prepare_dataset, "KEEP_ALL_BELOW", 100)
    run_prepare(monkeypatch, "--max-per-class", "30", "--pooled-benign")
    rows = both(week)
    # the cap of the class, not ten rows per file (which would be 26 rows with the six of day2.csv)
    assert sum(benign_per_file(rows).values()) == 30
    assert (rows[TARGET_COLUMN] == "dos").sum() == 50  # still below the limit
    first = part(week, "train"), part(week, "test")
    run_prepare(monkeypatch, "--max-per-class", "30", "--pooled-benign")
    pd.testing.assert_frame_equal(part(week, "train"), first[0])
    pd.testing.assert_frame_equal(part(week, "test"), first[1])


# ---- e. training rows whose feature vector occurs under more than one class ------------------


def test_conflicting_rows_marks_every_row_of_a_vector_with_two_classes():
    values = np.array([[1, 2], [1, 2], [3, 4], [3, 4], [5, 6], [1, 2], [7, 8]], dtype=np.float32)
    target = np.array(["benign", "dos", "dos", "dos", "benign", "benign", "dos"], dtype=object)
    marked = conflicting_rows(values, target)
    assert marked.dtype == bool
    # [1, 2] is benign twice and dos once: all three rows; [3, 4] is twice the same class: none
    assert marked.tolist() == [True, True, False, False, False, True, False]
    # every feature counts: the same first value is not the same vector
    apart = np.array([[1, 2], [1, 3]], dtype=np.float32)
    assert not conflicting_rows(apart, target[:2]).any()


def test_conflicting_rows_with_three_classes_and_in_any_order():
    values = np.array([[9.0], [1.0], [9.0], [2.0], [9.0], [9.0]], dtype=np.float32)
    target = np.array(["dos", "dos", "benign", "benign", "web_attack", "dos"], dtype=object)
    marked = [True, False, True, False, True, True]  # the four rows of 9
    assert conflicting_rows(values, target).tolist() == marked
    # the class of a row may also be a class index
    assert conflicting_rows(values, np.array([1, 1, 0, 0, 2, 1])).tolist() == marked
    order = np.array([5, 3, 1, 4, 0, 2])
    assert conflicting_rows(values[order], target[order]).tolist() == [True, False, False, True, True, True]


def test_conflicting_rows_takes_negative_zero_for_zero():
    values = np.array([[0.0, 1.0], [-0.0, 1.0], [0.0, 2.0], [-0.0, 2.0]], dtype=np.float32)
    assert values[0].tobytes() != values[1].tobytes()  # not the same bytes
    target = np.array(["benign", "dos", "dos", "dos"])
    assert conflicting_rows(values, target).tolist() == [True, True, False, False]


def test_conflicting_rows_without_a_conflict():
    values = np.array([[1.0], [1.0], [1.0000001], [2.0]], dtype=np.float32)
    # the third value is another float32 than 1.0, however close
    assert conflicting_rows(values, np.array(["benign", "benign", "dos", "dos"])).tolist() == [False] * 4
    empty = conflicting_rows(np.zeros((0, 3), dtype=np.float32), np.array([], dtype=object))
    assert empty.dtype == bool and len(empty) == 0


def marked_durations(root) -> dict[str, list[int]]:
    """Dataset label -> the `Flow Duration` of its marked training rows."""
    train = part(root, "train")
    marked = train[train[CONFLICT_COLUMN]]
    return {label: durations(rows) for label, rows in marked.groupby(DATASET_LABEL_COLUMN)}


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        # benign and brute_force share the vector 1; Hulk and HOIC share 30 but are one class
        ([], {"Benign": [1, 1], "FTP-BruteForce": [1]}),
        (
            ["--keep-ddos"],
            {"Benign": [1, 1], "FTP-BruteForce": [1], "DoS attacks-Hulk": [30], "DDOS attack-HOIC": [30]},
        ),
        # a label or a class that is left out cannot make a conflict; kept, it does
        (["--keep-slowhttptest"], {"Benign": [1, 1], "FTP-BruteForce": [1, 21, 22], SLOW: [21, 22]}),
        (["--keep-infiltration"], {"Benign": [1, 1, 3, 4], "FTP-BruteForce": [1], "Infilteration": [3, 4]}),
    ],
)
def test_training_rows_with_a_vector_of_two_classes_are_marked(overlap, monkeypatch, flags, expected):
    run_prepare(monkeypatch, "--split", "time-per-label", "--drop-conflicts", *flags)
    train, test = part(overlap, "train"), part(overlap, "test")
    assert list(train.columns) == [*FEATURES, TARGET_COLUMN, DATASET_LABEL_COLUMN, CONFLICT_COLUMN]
    assert train[CONFLICT_COLUMN].dtype == bool
    # 20 twice under FTP-BruteForce is one class; 2 is a training row of Benign only
    assert marked_durations(overlap) == expected
    counts = meta(overlap)["conflicting_training_rows"]
    assert {label: rows for label, rows in counts.items() if rows} == {
        label: len(rows) for label, rows in expected.items()
    }
    assert set(counts) <= set(train[DATASET_LABEL_COLUMN])
    # the test rows are not marked and all of them are there, also 2 and 9 of FTP-BruteForce
    assert list(test.columns) == [*FEATURES, TARGET_COLUMN, DATASET_LABEL_COLUMN]
    assert len(train) == 8 * train[DATASET_LABEL_COLUMN].nunique()
    assert len(test) == 2 * train[DATASET_LABEL_COLUMN].nunique()
    assert durations(test[test[DATASET_LABEL_COLUMN] == "FTP-BruteForce"]) == [2, 9]
    assert durations(test[test[DATASET_LABEL_COLUMN] == "Benign"]) == [8, 9]


def test_marking_removes_no_row_and_keep_conflicts_writes_no_column(overlap, monkeypatch):
    run_prepare(monkeypatch, "--split", "time-per-label", "--drop-conflicts")
    train, test = part(overlap, "train"), part(overlap, "test")
    assert int(train[CONFLICT_COLUMN].sum()) == 3
    # the first eight rows of a label, the marked ones among them
    for label in ("Benign", "FTP-BruteForce", "DoS attacks-Hulk", "DDOS attack-HOIC"):
        assert durations(train[train[DATASET_LABEL_COLUMN] == label]) == sorted(OVERLAP[label][:8])
        assert durations(test[test[DATASET_LABEL_COLUMN] == label]) == sorted(OVERLAP[label][8:])
    assert (len(train), len(test)) == (32, 8)
    assert meta(overlap)["drop_conflicts"] is True

    run_prepare(monkeypatch, "--split", "time-per-label", "--keep-conflicts")
    unmarked = part(overlap, "train")
    assert list(unmarked.columns) == [*FEATURES, TARGET_COLUMN, DATASET_LABEL_COLUMN]
    # apart from the column the two files are the same with and without the marks
    pd.testing.assert_frame_equal(train.drop(columns=[CONFLICT_COLUMN]), unmarked)
    pd.testing.assert_frame_equal(test, part(overlap, "test"))
    config = meta(overlap)
    assert config["drop_conflicts"] is False and config["conflicting_training_rows"] == {}


def test_the_marks_follow_the_training_part_of_the_default_split(dataset_root, monkeypatch):
    # thirty copies of one vector under each of two classes, and twenty rows of their own
    blocks = {"Benign": [5] * 30 + list(range(100, 120)), "FTP-BruteForce": [5] * 30 + list(range(200, 220))}
    flows(blocks).to_csv(dataset_root / "data" / "toy" / "day1.csv", index=False)
    run_prepare(monkeypatch, "--drop-conflicts")
    train, test = part(dataset_root, "train"), part(dataset_root, "test")
    assert (len(train), len(test)) == (80, 20)
    classes_of_the_vector = train.groupby(FEATURES)[TARGET_COLUMN].transform("nunique")
    assert train[CONFLICT_COLUMN].tolist() == (classes_of_the_vector > 1).tolist()
    assert train[CONFLICT_COLUMN].tolist() == (train[DURATION] == 5).tolist()
    assert set(train.loc[train[CONFLICT_COLUMN], TARGET_COLUMN]) == {"benign", "brute_force"}
    assert meta(dataset_root)["conflicting_training_rows"] == {
        label: int((train.loc[train[CONFLICT_COLUMN], DATASET_LABEL_COLUMN] == label).sum())
        for label in ("Benign", "FTP-BruteForce")
    }
    # the copies in the test part stay where they are, unmarked
    assert CONFLICT_COLUMN not in test.columns
    assert int((train[DURATION] == 5).sum()) + int((test[DURATION] == 5).sum()) == 60


# ---- feature_list.json and --as-dataset ------------------------------------------------------


def test_feature_list_records_the_class_configuration(overlap, monkeypatch):
    run_prepare(monkeypatch, "--split", "time-per-label", "--drop-conflicts")
    config = meta(overlap)
    assert set(config) == {*OLD_KEYS, *NEW_KEYS}
    assert config == {
        "features": FEATURES,
        "excluded_features": list(EXCLUDED_FEATURES),
        "split": "time-per-label",
        "dataset": "toy",
        "files": ["day1.csv"],
        "excluded_classes": ["infiltration"],
        "merged_classes": {"ddos": "dos"},
        "excluded_labels": [SLOW],
        "benign_sampling": "per-file",
        "drop_conflicts": True,
        "conflicting_training_rows": {
            "Benign": 2,
            "FTP-BruteForce": 1,
            "DoS attacks-Hulk": 0,
            "DDOS attack-HOIC": 0,
        },
    }
    assert read_feature_list(overlap / "processed") == config  # nothing is replaced by a default


@pytest.mark.parametrize(
    ("flag", "key", "value"),
    [
        ("--keep-ddos", "merged_classes", {}),
        ("--keep-slowhttptest", "excluded_labels", []),
        ("--keep-infiltration", "excluded_classes", []),
        ("--pooled-benign", "benign_sampling", "pooled"),
        ("--drop-conflicts", "drop_conflicts", True),  # the one item that is off by default
    ],
)
def test_a_flag_changes_its_own_item_only(week, monkeypatch, flag, key, value):
    default = {
        "excluded_classes": ["infiltration"],
        "merged_classes": {"ddos": "dos"},
        "excluded_labels": [SLOW],
        "benign_sampling": "per-file",
        "drop_conflicts": False,
    }
    assert default[key] != value
    run_prepare(monkeypatch, flag)
    config = meta(week)
    assert set(config) == {*OLD_KEYS, *NEW_KEYS}
    assert {name: config[name] for name in default} == {**default, key: value}


def test_as_dataset_gives_the_classes_and_the_files_of_the_dataset(week, monkeypatch):
    run_prepare(monkeypatch, "--as-dataset")
    config = meta(week)
    assert set(config) == set(OLD_KEYS)
    assert config == {
        "features": FEATURES,
        "excluded_features": list(EXCLUDED_FEATURES),
        "split": "random",
        "dataset": "toy",
        "files": ["day1.csv", "day2.csv", "day3.csv"],
        "excluded_classes": [],
    }
    for name in ("train", "test"):
        assert list(part(week, name).columns) == [*FEATURES, TARGET_COLUMN, DATASET_LABEL_COLUMN]
    rows = both(week)
    assert len(rows) == WEEK_ROWS  # every row of the three files
    in_the_files = [d for blocks in WEEK.values() for block in blocks.values() for d in block]
    assert durations(rows) == sorted(in_the_files)
    assert classes_by_label(rows) == {
        "Benign": {"benign"},
        "DoS attacks-Hulk": {"dos"},
        SLOW: {"dos"},
        "FTP-BruteForce": {"brute_force"},
        **dict.fromkeys(DDOS_LABELS, {"ddos"}),
        "Infilteration": {"infiltration"},
    }
    # read back, the file describes the split as one written before the class configuration
    read = read_feature_list(week / "processed")
    assert {name: read[name] for name in NEW_KEYS[:4]} == {
        "merged_classes": {},
        "excluded_labels": [],
        "benign_sampling": "pooled",
        "drop_conflicts": False,
    }
    assert load_conflicts("train", week / "processed") is None


def test_as_dataset_is_the_five_flags_together(week, monkeypatch):
    monkeypatch.setattr(prepare_dataset, "KEEP_ALL_BELOW", 10)  # every class is sampled down to the cap
    run_prepare(monkeypatch, "--max-per-class", "15", "--as-dataset")
    train, test = part(week, "train"), part(week, "test")
    assert pd.concat([train, test])[TARGET_COLUMN].value_counts().to_dict() == dict.fromkeys(
        ["benign", "dos", "ddos", "brute_force", "infiltration"], 15
    )
    as_dataset = meta(week)

    run_prepare(monkeypatch, "--max-per-class", "15", *FIVE_FLAGS)
    pd.testing.assert_frame_equal(part(week, "train"), train)
    pd.testing.assert_frame_equal(part(week, "test"), test)
    config = meta(week)
    assert {name: config[name] for name in OLD_KEYS} == as_dataset
    assert {name: config[name] for name in NEW_KEYS} == {
        "merged_classes": {},
        "excluded_labels": [],
        "benign_sampling": "pooled",
        "drop_conflicts": False,
        "conflicting_training_rows": {},
    }


def test_as_dataset_still_leaves_out_a_class_that_is_named(week, monkeypatch):
    run_prepare(monkeypatch, "--as-dataset", "--exclude-class", "infiltration")
    assert meta(week)["excluded_classes"] == ["infiltration"]
    assert set(both(week)[TARGET_COLUMN]) == {"benign", "dos", "ddos", "brute_force"}


# ---- mlcommon: the feature list of an older split and the marks of the training rows -----------

OLDER_FEATURE_LIST = {
    "features": ["Protocol", "Flow Duration"],
    "excluded_features": ["Dst Port"],
    "split": "time",
    "dataset": "toy",
    "files": ["day1.csv"],
    "excluded_classes": ["infiltration"],
}
DEFAULTS = {"merged_classes": {}, "excluded_labels": [], "benign_sampling": "pooled", "drop_conflicts": False}


def test_feature_list_written_before_the_class_configuration_gets_its_defaults(tmp_path):
    (tmp_path / "feature_list.json").write_text(json.dumps(OLDER_FEATURE_LIST))
    assert read_feature_list(tmp_path) == {**OLDER_FEATURE_LIST, **DEFAULTS}

    # a file written before the files and the excluded classes were recorded
    oldest = {name: OLDER_FEATURE_LIST[name] for name in ("features", "excluded_features", "split")}
    (tmp_path / "feature_list.json").write_text(json.dumps(oldest))
    assert read_feature_list(tmp_path) == {**oldest, "files": [], "excluded_classes": [], **DEFAULTS}

    # what a file records is not replaced by a default
    recorded = {
        **OLDER_FEATURE_LIST,
        "merged_classes": {"ddos": "dos"},
        "excluded_labels": [SLOW],
        "benign_sampling": "per-file",
        "drop_conflicts": True,
        "conflicting_training_rows": {"Benign": 2},
    }
    (tmp_path / "feature_list.json").write_text(json.dumps(recorded))
    assert read_feature_list(tmp_path) == recorded


def test_feature_list_in_the_first_format_gets_the_defaults_too(tmp_path):
    (tmp_path / "feature_list.json").write_text(json.dumps(["Dst Port", "Flow Duration"]))
    config = read_feature_list(tmp_path)
    assert config["features"] == ["Dst Port", "Flow Duration"]
    assert {name: config[name] for name in DEFAULTS} == DEFAULTS


def test_load_conflicts_reads_the_marks_of_the_training_rows(overlap, monkeypatch):
    run_prepare(monkeypatch, "--split", "time-per-label", "--drop-conflicts")
    processed = overlap / "processed"
    conflicts = load_conflicts("train", processed)
    assert isinstance(conflicts, np.ndarray) and conflicts.dtype == bool
    assert conflicts.tolist() == part(overlap, "train")[CONFLICT_COLUMN].tolist()
    assert (len(conflicts), int(conflicts.sum())) == (32, 3)
    assert load_conflicts(processed_dir=processed).tolist() == conflicts.tolist()  # train is the default
    assert load_conflicts("test", processed) is None  # the test rows are never marked

    run_prepare(monkeypatch, "--split", "time-per-label", "--keep-conflicts")
    assert load_conflicts("train", processed) is None


def test_load_conflicts_of_a_hand_written_split(tmp_path):
    rows = pd.DataFrame({"a": [1.0, 2.0, 3.0], TARGET_COLUMN: "benign"})
    rows.to_parquet(tmp_path / "test.parquet")
    rows.assign(**{CONFLICT_COLUMN: [False, True, False]}).to_parquet(tmp_path / "train.parquet")
    assert load_conflicts("train", tmp_path).tolist() == [False, True, False]
    assert load_conflicts("test", tmp_path) is None


# ---- train_xgboost: marked rows are not fitted -------------------------------------------------

CLASSES = ["benign", "dos"]


@pytest.fixture()
def marked_training():
    """benign and dos are apart in `signal`; the marked rows are one vector under both classes.

    `flag` is 1 in the marked rows only, so the trees can split on it only when those rows are
    fitted.
    """
    signal = np.repeat([0.0, 10.0, 0.0, 0.0], [200, 200, 20, 180])
    flag = np.repeat([0.0, 0.0, 1.0, 1.0], [200, 200, 20, 180])
    x_train = pd.DataFrame({"signal": signal, "flag": flag}, dtype=np.float32)
    y_train = np.repeat([0, 1, 0, 1], [200, 200, 20, 180])
    labels = np.where(y_train == 1, "DoS attacks-Hulk", "Benign")
    conflicts = flag == 1.0
    x_test = pd.DataFrame({"signal": np.repeat([0.0, 10.0], 20), "flag": 0.0}, dtype=np.float32)
    return x_train, y_train, labels, conflicts, x_test, np.repeat([0, 1], 20)


@pytest.fixture()
def tiny_trees(monkeypatch):
    monkeypatch.setitem(PARAMS, "n_estimators", 10)
    monkeypatch.setitem(PARAMS, "max_depth", 3)


def split_features(result: dict) -> set[str]:
    """The features the trees of a trained model split on."""
    return set(result["model"].get_booster().get_score())


def test_train_leaves_the_marked_rows_out_of_the_fitting(marked_training, tiny_trees):
    x_train, y_train, labels, conflicts, x_test, y_test = marked_training
    plain = train(x_train, y_train, labels, x_test, y_test, CLASSES, 0.125)
    result = train(x_train, y_train, labels, x_test, y_test, CLASSES, 0.125, conflicts)

    # the validation rows are the rows held out without the marks, marked ones among them
    assert result["validation_rows"].tolist() == plain["validation_rows"].tolist()
    assert len(result["validation_rows"]) == 75 and conflicts[result["validation_rows"]].any()
    assert result["metrics"]["operating_point"]["validation_rows"] == 75
    # the rows that would have been fitted, without the marked ones
    would_fit = plain["fit_rows"]
    assert conflicts[would_fit].any()
    assert not conflicts[result["fit_rows"]].any()
    assert result["fit_rows"].tolist() == would_fit[~conflicts[would_fit]].tolist()
    assert result["left_out_rows"].tolist() == would_fit[conflicts[would_fit]].tolist()
    # every marked row is left out or held out for validation, none is lost
    marked = np.flatnonzero(conflicts)
    held_out = np.intersect1d(marked, result["validation_rows"])
    assert sorted([*result["left_out_rows"], *held_out]) == marked.tolist()
    assert len(result["fit_rows"]) + len(result["left_out_rows"]) + len(result["validation_rows"]) == 600

    # the model itself: fitted on the marked rows it splits on `flag`, without them it cannot
    assert split_features(plain) == {"signal", "flag"}
    assert split_features(result) == {"signal"}
    looks_marked = pd.DataFrame({"signal": [0.0], "flag": [1.0]}, dtype=np.float32)
    assert plain["model"].predict_proba(looks_marked)[0].argmax() == 1  # nine in ten such rows are dos
    assert result["model"].predict_proba(looks_marked)[0].argmax() == 0  # signal 0 is benign


def test_train_without_marks_fits_every_row_that_is_not_held_out(marked_training, tiny_trees):
    x_train, y_train, labels, conflicts, x_test, y_test = marked_training
    plain = train(x_train, y_train, labels, x_test, y_test, CLASSES, 0.125, None)
    assert len(plain["left_out_rows"]) == 0
    assert sorted([*plain["fit_rows"], *plain["validation_rows"]]) == list(range(600))
    assert (len(plain["fit_rows"]), len(plain["validation_rows"])) == (525, 75)
    assert split_features(plain) == {"signal", "flag"}  # the rows of the fixture's marks are fitted

    # a split whose column marks no row gives the same model
    unmarked = train(x_train, y_train, labels, x_test, y_test, CLASSES, 0.125, np.zeros(600, dtype=bool))
    assert len(unmarked["left_out_rows"]) == 0
    assert unmarked["fit_rows"].tolist() == plain["fit_rows"].tolist()
    assert unmarked["validation_rows"].tolist() == plain["validation_rows"].tolist()
    assert unmarked["thresholds"] == pytest.approx(plain["thresholds"], abs=1e-3)
    assert unmarked["metrics"]["accuracy"] == plain["metrics"]["accuracy"]


def test_train_without_validation_leaves_out_every_marked_row(marked_training, tiny_trees):
    x_train, y_train, labels, conflicts, x_test, y_test = marked_training
    result = train(x_train, y_train, labels, x_test, y_test, CLASSES, 0, conflicts)
    assert result["fit_rows"].tolist() == np.flatnonzero(~conflicts).tolist()
    assert result["left_out_rows"].tolist() == np.flatnonzero(conflicts).tolist()
    assert len(result["validation_rows"]) == 0 and result["thresholds"] == {}
    assert split_features(result) == {"signal"}

    everything = train(x_train, y_train, labels, x_test, y_test, CLASSES, 0)
    assert everything["fit_rows"].tolist() == list(range(600)) and len(everything["left_out_rows"]) == 0


# ---- evaluate: a raw CSV scored with the class configuration of the model ----------------------

MODEL_CONFIG = {"merged_classes": {"ddos": "dos"}, "excluded_labels": [SLOW]}


@pytest.fixture(scope="module")
def dos_model():
    """`rule` is 40 for an attack row and 20 for a benign one, as in test_evaluate.py."""
    x, y = rule_rows(300, seed=1)
    classifier = XGBClassifier(
        objective="multi:softprob", num_class=2, tree_method="hist", n_estimators=10, max_depth=3
    )
    return classifier.fit(x, y)


def save_model(model, folder, config: dict | None = None):
    """A model folder with the classes benign and dos; `config` goes into its metrics.json."""
    folder.mkdir()
    model.save_model(folder / "model.ubj")
    (folder / "features.json").write_text(json.dumps(MODEL_FEATURES))
    (folder / "label_map.json").write_text(json.dumps({"benign": 0, "dos": 1}))
    metrics = {"version": folder.name, "files": ["day1.csv"], **(config or {})}
    (folder / "metrics.json").write_text(json.dumps(metrics))
    return folder


@pytest.fixture()
def capture(tmp_path):
    """A raw CSV with the labels that the class configuration treats in a way of their own.

    A row with `rule` 40 is taken for dos, a row with 20 for benign: one HOIC row and one
    Infilteration row look benign.
    """
    blocks = {
        "Benign": [20, 20, 20, 20],
        "DoS attacks-Hulk": [40, 40],
        "DDOS attack-HOIC": [40, 40, 20],
        SLOW: [40, 40],
        "Infilteration": [40, 20],
    }
    rows = pd.DataFrame(
        {
            "Dst Port": 80,
            "rule": [value for values in blocks.values() for value in values],
            "noise_a": 0.0,
            "noise_b": 5.0,
            "Timestamp": "21/02/2018 08:00:00",
            "Label": [label for label, values in blocks.items() for _ in values],
        }
    )
    path = tmp_path / "capture.csv"
    rows.to_csv(path, index=False)
    return path


def test_score_csv_follows_the_class_configuration_of_the_model(dos_model, capture, tmp_path):
    folder = save_model(dos_model, tmp_path / "xgb-test", MODEL_CONFIG)
    table, info = score_csv(folder, capture)
    assert info["rows"] == 13 and info["classes"] == CLASSES
    by_label = {row["dataset_label"]: row for row in table}
    assert list(by_label) == ["Benign", "DDOS attack-HOIC", "DoS attacks-Hulk", SLOW, "Infilteration"]

    # a ddos label is a label of the class dos: known to the model, and right when it is taken for dos
    hoic = by_label["DDOS attack-HOIC"]
    assert hoic["attack_type"] == "dos"
    assert (hoic["class_known_to_model"], hoic["left_out_of_training"]) == (True, False)
    assert (hoic["rows"], hoic["alerted"], hoic["right_class"]) == (3, 2, 2)
    assert hoic["right_class_default"] == 2 and hoic["predicted"] == {"benign": 1, "dos": 2}
    hulk = by_label["DoS attacks-Hulk"]
    assert (hulk["attack_type"], hulk["class_known_to_model"], hulk["right_class"]) == ("dos", True, 2)

    # the label that was left out: its class is one of the model, its rows are not
    slow = by_label[SLOW]
    assert slow["attack_type"] == "dos"
    assert (slow["class_known_to_model"], slow["left_out_of_training"]) == (False, True)
    assert (slow["rows"], slow["alerted"], slow["predicted"]) == (2, 2, {"dos": 2})
    assert (slow["right_class"], slow["right_class_default"]) == (0, 0)

    infiltration = by_label["Infilteration"]
    assert (infiltration["attack_type"], infiltration["class_known_to_model"]) == ("infiltration", False)
    assert (infiltration["left_out_of_training"], infiltration["right_class"]) == (False, 0)
    benign = by_label["Benign"]
    assert (benign["class_known_to_model"], benign["left_out_of_training"]) == (True, False)
    assert (benign["alerted"], benign["right_class"]) == (0, 0)

    report = "\n".join(csv_report(folder, capture))
    assert "| DDOS attack-HOIC | dos | 3 | 2 | 0.6667 | 2 | 0.6667 | yes | benign: 1, dos: 2 |" in report
    assert "| DoS attacks-Hulk | dos | 2 | 2 | 1.0000 | 2 | 1.0000 | yes | dos: 2 |" in report
    assert (
        "| DoS attacks-SlowHTTPTest | dos | 2 | 2 | 1.0000 | - | - | no, label left out of training | dos: 2 |"
        in report
    )
    assert "| Infilteration | infiltration | 2 | 1 | 0.5000 | - | - | no | benign: 1, dos: 1 |" in report
    assert "| Benign | benign | 4 | 0 | 0.0000 | - | - | yes | benign: 4 |" in report
    assert report.count("label left out of training") == 1


def test_score_csv_of_a_model_without_a_class_configuration(dos_model, capture, tmp_path):
    folder = save_model(dos_model, tmp_path / "xgb-test")
    table, _ = score_csv(folder, capture)
    by_label = {row["dataset_label"]: row for row in table}
    # ddos is a class of its own that this model was not trained on
    hoic = by_label["DDOS attack-HOIC"]
    assert hoic["attack_type"] == "ddos"
    assert (hoic["class_known_to_model"], hoic["left_out_of_training"]) == (False, False)
    assert (hoic["alerted"], hoic["right_class"], hoic["right_class_default"]) == (2, 0, 0)
    # and every label of the class dos is known to it
    slow = by_label[SLOW]
    assert slow["attack_type"] == "dos"
    assert (slow["class_known_to_model"], slow["left_out_of_training"]) == (True, False)
    assert (slow["alerted"], slow["right_class"]) == (2, 2)
    assert not any(row["left_out_of_training"] for row in table)

    report = "\n".join(csv_report(folder, capture))
    assert "| DDOS attack-HOIC | ddos | 3 | 2 | 0.6667 | - | - | no | benign: 1, dos: 2 |" in report
    assert "| DoS attacks-SlowHTTPTest | dos | 2 | 2 | 1.0000 | 2 | 1.0000 | yes | dos: 2 |" in report
    assert "label left out of training" not in report

    # the same without a metrics.json in the folder
    (folder / "metrics.json").unlink()
    assert score_csv(folder, capture)[0] == table


def test_the_class_configuration_changes_no_count_of_alerted_rows(dos_model, capture, tmp_path):
    configured, _ = score_csv(save_model(dos_model, tmp_path / "xgb-configured", MODEL_CONFIG), capture)
    plain, _ = score_csv(save_model(dos_model, tmp_path / "xgb-plain"), capture)
    for name in ("dataset_label", "rows", "alerted", "share_alerted", "alerted_default", "predicted"):
        assert [row[name] for row in configured] == [row[name] for row in plain]


def test_score_csv_with_the_class_configuration_and_thresholds(dos_model, capture, tmp_path):
    folder = save_model(dos_model, tmp_path / "xgb-test", MODEL_CONFIG)
    # a threshold no probability reaches: nothing alerts, the counts at 0.5 stay
    (folder / "thresholds.json").write_text(json.dumps({"thresholds": {"dos": 1.0001}}))
    by_label = {row["dataset_label"]: row for row in score_csv(folder, capture)[0]}
    hoic, slow = by_label["DDOS attack-HOIC"], by_label[SLOW]
    assert (hoic["alerted"], hoic["right_class"]) == (0, 0)
    assert (hoic["alerted_default"], hoic["right_class_default"]) == (2, 2)
    assert (slow["alerted_default"], slow["right_class"], slow["right_class_default"]) == (2, 0, 0)
    report = "\n".join(csv_report(folder, capture))
    assert (
        "| DDOS attack-HOIC | dos | 3 | 0 | 0.0000 | 0 | 0.0000 | 2 | 0.6667 | 2 | 0.6667 | yes |" in report
    )
    assert (
        "| DoS attacks-SlowHTTPTest | dos | 2 | 0 | 0.0000 | - | - | 2 | 1.0000 | - | - "
        "| no, label left out of training |" in report
    )


# ---- evaluate: test rows that are a copy of a training row -------------------------------------


def identical_split(folder, marks: list[bool] | None):
    """Four training rows and six test rows with two features; `marks` is the conflict column."""
    (folder / "feature_list.json").write_text(json.dumps({"features": ["a", "b"], "excluded_features": []}))
    train_rows = pd.DataFrame({"a": [1.0, 2.0, 2.0, 3.0], "b": [1.0, 2.0, 2.0, 3.0]}, dtype=np.float32)
    train_rows[TARGET_COLUMN] = ["benign", "benign", "brute_force", "brute_force"]
    train_rows[DATASET_LABEL_COLUMN] = ["Benign", "Benign", "FTP-BruteForce", "FTP-BruteForce"]
    if marks is not None:
        train_rows[CONFLICT_COLUMN] = marks
    train_rows.to_parquet(folder / "train.parquet")
    test_rows = pd.DataFrame(
        {"a": [1.0, 2.0, 9.0, 2.0, 3.0, 3.0], "b": [1.0, 2.0, 9.0, 2.0, 3.0, 3.0]}, dtype=np.float32
    )
    test_rows[TARGET_COLUMN] = ["benign"] * 3 + ["brute_force"] * 3
    test_rows[DATASET_LABEL_COLUMN] = ["Benign"] * 3 + ["FTP-BruteForce"] * 2 + ["SSH-Bruteforce"]
    test_rows.to_parquet(folder / "test.parquet")


def test_identical_to_training_counts_copies_of_marked_rows_apart(tmp_path):
    # the vector (2, 2) is a training row of both classes: marked, not fitted
    identical_split(tmp_path, [False, True, True, False])
    table = identical_to_training(tmp_path)
    labels = ["Benign", "FTP-BruteForce", "SSH-Bruteforce", "all"]
    assert [entry["dataset_label"] for entry in table] == labels
    # of the three Benign rows (1, 1) is a copy, (2, 2) a copy of a marked row and (9, 9) is new
    counts = [(entry["rows"], entry["identical"], entry["left_out"]) for entry in table]
    assert counts == [(3, 1, 1), (2, 1, 1), (1, 1, 0), (6, 3, 2)]
    assert [entry["share_identical"] for entry in table] == pytest.approx([1 / 3, 0.5, 1.0, 0.5])
    assert [entry["share_left_out"] for entry in table] == pytest.approx([1 / 3, 0.5, 0.0, 1 / 3])
    keys = {"dataset_label", "rows", "identical", "share_identical", "left_out", "share_left_out"}
    assert all(set(entry) == keys for entry in table)

    report = "\n".join(identical_section(table))
    assert (
        "| dataset label | test rows | identical to a training row | share "
        "| copy of a training row that was left out | share |" in report
    )
    assert "| Benign | 3 | 1 | 0.3333 | 1 | 0.3333 |" in report
    assert "| SSH-Bruteforce | 1 | 1 | 1.0000 | 0 | 0.0000 |" in report
    assert "| all | 6 | 3 | 0.5000 | 2 | 0.3333 |" in report


def test_identical_to_training_without_marks_has_the_keys_it_always_had(tmp_path):
    identical_split(tmp_path, None)
    table = identical_to_training(tmp_path)
    # every copy of a training row counts, also of the vector with two classes
    assert table == [
        {"dataset_label": "Benign", "rows": 3, "identical": 2, "share_identical": pytest.approx(2 / 3)},
        {"dataset_label": "FTP-BruteForce", "rows": 2, "identical": 2, "share_identical": 1.0},
        {"dataset_label": "SSH-Bruteforce", "rows": 1, "identical": 1, "share_identical": 1.0},
        {"dataset_label": "all", "rows": 6, "identical": 5, "share_identical": pytest.approx(5 / 6)},
    ]
    report = "\n".join(identical_section(table))
    assert "| dataset label | test rows | identical to a training row | share |\n" in report
    assert "| Benign | 3 | 2 | 0.6667 |\n" in report and "| all | 6 | 5 | 0.8333 |" in report
    assert "left out" not in report


def test_identical_to_training_with_a_column_that_marks_no_row(tmp_path):
    identical_split(tmp_path, [False, False, False, False])
    table = identical_to_training(tmp_path)
    assert [entry["identical"] for entry in table] == [2, 2, 1, 5]  # as without the column
    assert all((entry["left_out"], entry["share_left_out"]) == (0, 0.0) for entry in table)
    assert "copy of a training row that was left out" in "\n".join(identical_section(table))


def test_identical_to_training_of_a_prepared_split(overlap, monkeypatch):
    run_prepare(monkeypatch, "--split", "time-per-label", "--drop-conflicts")
    table = {entry["dataset_label"]: entry for entry in identical_to_training(overlap / "processed")}
    # the test row 2 of FTP-BruteForce is a copy of an unmarked training row of Benign
    assert (table["FTP-BruteForce"]["rows"], table["FTP-BruteForce"]["identical"]) == (2, 1)
    assert (table["all"]["rows"], table["all"]["identical"], table["all"]["left_out"]) == (8, 1, 0)

    # 1 at the end of FTP-BruteForce is a test row: a copy of the marked training rows of Benign
    blocks = {**OVERLAP, "FTP-BruteForce": [1, 20, 20, 21, 22, 23, 24, 25, 2, 1]}
    flows(blocks).to_csv(overlap / "data" / "toy" / "day1.csv", index=False)
    run_prepare(monkeypatch, "--split", "time-per-label", "--drop-conflicts")
    table = {entry["dataset_label"]: entry for entry in identical_to_training(overlap / "processed")}
    ftp = table["FTP-BruteForce"]
    assert (ftp["rows"], ftp["identical"], ftp["left_out"]) == (2, 1, 1)
    assert (ftp["share_identical"], ftp["share_left_out"]) == (0.5, 0.5)
    assert (table["all"]["identical"], table["all"]["left_out"]) == (1, 1)

    run_prepare(monkeypatch, "--split", "time-per-label", "--keep-conflicts")
    table = {entry["dataset_label"]: entry for entry in identical_to_training(overlap / "processed")}
    assert table["FTP-BruteForce"] == {
        "dataset_label": "FTP-BruteForce",
        "rows": 2,
        "identical": 2,
        "share_identical": 1.0,
    }


def test_conflicting_rows_are_not_marked_by_default(overlap, monkeypatch):
    """Leaving these rows out of the fitting was measured to do harm (docs/evaluation.md)."""
    assert prepare_dataset.DROP_CONFLICTS is False
    run_prepare(monkeypatch, "--split", "time-per-label")
    assert CONFLICT_COLUMN not in part(overlap, "train").columns
    config = meta(overlap)
    assert config["drop_conflicts"] is False and config["conflicting_training_rows"] == {}
    assert load_conflicts("train", overlap / "processed") is None  # every training row is fitted
    default_train = part(overlap, "train")

    # --drop-conflicts turns the marking on and changes nothing else
    run_prepare(monkeypatch, "--split", "time-per-label", "--drop-conflicts")
    marked = part(overlap, "train")
    assert meta(overlap)["drop_conflicts"] is True and int(marked[CONFLICT_COLUMN].sum()) == 3
    pd.testing.assert_frame_equal(marked.drop(columns=[CONFLICT_COLUMN]), default_train)

    # --keep-conflicts and --as-dataset keep it off, also next to --drop-conflicts
    for flags in (
        ["--keep-conflicts"],
        ["--drop-conflicts", "--keep-conflicts"],
        ["--drop-conflicts", "--as-dataset"],
    ):
        run_prepare(monkeypatch, "--split", "time-per-label", *flags)
        assert CONFLICT_COLUMN not in part(overlap, "train").columns
