"""Clean the dataset CSVs, map labels to the attack_type enum and write a train/test split.

usage: python ml/prepare_dataset.py [--dataset cse-cic-ids2018] [--files PATTERN ...]
                                    [--exclude-files PATTERN ...] [--exclude-class CLASS]
                                    [--max-per-class 200000]
                                    [--split random|random-per-class|time|time-per-label]
                                    [--keep-shortcuts]
                                    [--keep-ddos] [--keep-slowhttptest] [--keep-infiltration]
                                    [--pooled-benign] [--drop-conflicts] [--as-dataset]

Reads every CSV in ml/data/<dataset>/ that matches --files (CICFlowMeter format with a 'Label'
column; by default all of them) and writes
ml/data/processed/train.parquet, test.parquet and feature_list.json.

No file is loaded whole: the files are read in chunks of 200,000 rows and the row cap per class
is applied while reading, so the memory used does not grow with the size of a file.

The classes follow the class configuration below (CLASS CONFIGURATION in this file). Items a to d
are on by default and each has a flag that turns it off; item e is off by default and
--drop-conflicts turns it on. --as-dataset turns all five off and gives the classes and the
sampling that were used up to xgb-2026.11.5.
"""

import argparse
import logging
from collections import Counter
from dataclasses import dataclass
from fnmatch import fnmatch

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from mlcommon import (
    BENIGN,
    CLASS_ORDER,
    CONFLICT_COLUMN,
    DATA_DIR,
    DATASET_LABEL_COLUMN,
    PROCESSED_DIR,
    RANDOM_STATE,
    TARGET_COLUMN,
    text_table,
    write_json,
)

log = logging.getLogger("prepare_dataset")

LABEL_COLUMN = "Label"
# identifiers and leakage: they describe one capture, not the behaviour of a flow
DROP_COLUMNS = ("Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp")
# Shortcut features: in the dataset they separate attack from benign traffic through how the
# capture was set up (the service port that was attacked, the TCP stack of the attacker machines),
# not through what the flow does. A model trained with them learns the capture, see
# docs/evaluation.md. They are left out unless --keep-shortcuts is given.
EXCLUDED_FEATURES = (
    "Dst Port",
    "Fwd Seg Size Min",
    "Init Fwd Win Byts",
    "Init Bwd Win Byts",
    "Fwd Header Len",
    "Bwd Header Len",
)
# ---- CLASS CONFIGURATION of the final model ------------------------------------------------------
# Every item answers a problem that was measured in the dataset (docs/evaluation.md, "Dataset
# problems found"). The flag in brackets turns the item off.
# a. dos and ddos are one class, `dos` [--keep-ddos]. The features of one flow do not show whether
#    one source or many sources attack a target; the HTTP floods of 16-02 (dos) and 21-02 (ddos)
#    are copies of each other. The correlation agent calls an incident ddos when many sources hit
#    one target, and `ddos` stays in the attack_type enum of the alert format.
MERGED_CLASSES = {"ddos": "dos"}
# b. this label is left out [--keep-slowhttptest]: its rows are the same traffic as FTP-BruteForce
#    under another class.
EXCLUDED_LABELS = ("DoS attacks-SlowHTTPTest",)
# c. this class is left out [--keep-infiltration]: its rows share their feature vectors with
#    benign rows.
EXCLUDED_CLASSES = ("infiltration",)
# d. the benign rows are sampled per file, the same number from every capture day
#    [--pooled-benign]. One sample over all files takes most of its rows from the largest file.
# e. a training row whose feature vector occurs under more than one class is marked in
#    train.parquet and is not used to fit the classifier. The test rows are not touched. This
#    item is OFF by default: it was measured to do harm (xgb-2026.11.6 in docs/evaluation.md,
#    "Final 7th-semester model"). --drop-conflicts turns it on; --keep-conflicts is the default
#    and is still accepted.
DROP_CONFLICTS = False
SPLITS = ("random", "random-per-class", "time", "time-per-label")
# a class with fewer rows than this is never sampled down, whatever --max-per-class says
KEEP_ALL_BELOW = 5_000
CHUNK_ROWS = 200_000
TEST_SIZE = 0.2
FLOAT32_MAX = float(np.finfo(np.float32).max)
# columns of the bookkeeping array that travels with every sampled row
POSITION, LABEL_ORDINAL, LABEL_CODE = 0, 1, 2

_EXACT_LABELS = {
    "benign": "benign",
    "ftp-bruteforce": "brute_force",
    "ssh-bruteforce": "brute_force",
    "brute force -web": "web_attack",
    "brute force -xss": "web_attack",
    "sql injection": "web_attack",
    "bot": "botnet",
    "infilteration": "infiltration",  # spelling used by the dataset
    "infiltration": "infiltration",
}


def read_chunks(path):
    """The rows of a CSV in chunks of CHUNK_ROWS rows; a file is never loaded whole.

    The identifier columns are not parsed: the 20-02-2018 file carries four of them in 4 GB.
    """
    return pd.read_csv(
        path,
        chunksize=CHUNK_ROWS,
        low_memory=False,
        on_bad_lines="warn",
        usecols=lambda name: str(name).strip() not in DROP_COLUMNS,
    )


def select_files(source, patterns: list[str], exclude: list[str]) -> list:
    """The CSV files of the folder that match one of `patterns` and none of `exclude`, by name."""
    files = sorted(
        f
        for f in source.iterdir()
        if f.is_file() and f.suffix.lower() == ".csv" and any(fnmatch(f.name, p) for p in patterns)
    )
    return [f for f in files if not any(fnmatch(f.name, p) for p in exclude)]


def label_key(raw) -> str:
    """A dataset label without case and without extra spaces, to compare labels."""
    return " ".join(str(raw).strip().lower().split())


def map_label(raw) -> str | None:
    """Dataset label -> attack_type, or None when the label is not known.

    This is the class of the label in the dataset. `model_class` gives the class a model is
    trained with, which can merge two of them.
    """
    if not isinstance(raw, str):
        return None
    key = " ".join(raw.strip().lower().split())
    if key in _EXACT_LABELS:
        return _EXACT_LABELS[key]
    if key.startswith("dos attacks-"):
        return "dos"
    if key.startswith("ddos"):
        return "ddos"
    return None


def model_class(raw, merged: dict[str, str] | None = None) -> str | None:
    """Dataset label -> the class a model with these merged classes is trained with."""
    mapped = map_label(raw)
    return (merged or {}).get(mapped, mapped)


@dataclass
class CleanChunk:
    values: np.ndarray  # float32, finite, one column per feature
    feature_names: list[str]
    attack_type: np.ndarray  # mapped label per kept row
    raw_labels: np.ndarray  # dataset label per kept row
    dataset_labels: Counter  # dataset label -> rows kept
    unknown_labels: Counter  # dataset label -> rows dropped
    header_rows: int  # repeated header rows dropped


def clean_chunk(
    chunk: pd.DataFrame, feature_names: list[str] | None = None, excluded: tuple[str, ...] = ()
) -> CleanChunk:
    """Drop header repeats and unknown labels, make every feature a finite float32.

    'Infinity', NaN and text in a numeric column become 0, the same value the detection agent
    uses for a feature that is missing from a FlowRecord. With `feature_names` the columns are
    put in that order and a column the chunk does not have is filled with 0. Columns named in
    `excluded` are left out.
    """
    chunk = chunk.rename(columns=lambda c: str(c).strip())
    if LABEL_COLUMN not in chunk.columns:
        raise ValueError(f"no '{LABEL_COLUMN}' column")
    raw = chunk[LABEL_COLUMN].astype(str).str.strip()
    is_header = (raw.str.lower() == LABEL_COLUMN.lower()).to_numpy()
    lookup = {value: map_label(value) for value in raw.unique()}
    mapped = raw.map(lookup)
    keep = mapped.notna().to_numpy()

    features = chunk.drop(columns=[LABEL_COLUMN, *DROP_COLUMNS, *excluded], errors="ignore")[keep]
    features = features.apply(pd.to_numeric, errors="coerce")
    if feature_names is not None:
        features = features.reindex(columns=feature_names)
    values = features.to_numpy(dtype=np.float64, copy=True)  # pandas may hand out a read-only view
    values[~np.isfinite(values)] = 0.0
    values = np.clip(values, -FLOAT32_MAX, FLOAT32_MAX).astype(np.float32)
    return CleanChunk(
        values=values,
        feature_names=list(features.columns),
        attack_type=mapped[keep].to_numpy(dtype=object),
        raw_labels=raw[keep].to_numpy(dtype=object),
        dataset_labels=Counter(raw[keep].tolist()),
        unknown_labels=Counter(raw[~keep & ~is_header].tolist()),
        header_rows=int(is_header.sum()),
    )


class ClassSampler:
    """Keeps at most `cap` uniformly sampled rows per class without holding the dataset in memory.

    Every row gets a random key; the `cap` rows with the smallest keys stay. cap=0 keeps all rows.
    A class with fewer than `keep_all_below` rows keeps all of them even when `cap` is smaller.
    `extras` is an integer array with one row of bookkeeping per data row; it is sampled with them.
    """

    def __init__(self, cap: int, rng: np.random.Generator, keep_all_below: int = 0):
        self.cap = cap
        self.keep_all_below = keep_all_below
        # rows held while reading: enough to keep a small class whole; trimmed to `cap` at the end
        self._limit = max(cap, keep_all_below - 1) if cap else 0
        self.rng = rng
        self.seen: Counter = Counter()
        self._rows: dict[str, list[np.ndarray]] = {}
        self._extras: dict[str, list[np.ndarray]] = {}
        self._keys: dict[str, np.ndarray] = {}

    def add(self, label: str, rows: np.ndarray, extras: np.ndarray | None = None) -> None:
        if extras is None:
            extras = np.empty((len(rows), 0), dtype=np.int64)
        self.seen[label] += len(rows)
        if not self.cap:
            self._rows.setdefault(label, []).append(rows)
            self._extras.setdefault(label, []).append(extras)
            return
        keys = self.rng.random(len(rows))
        kept_keys = self._keys.get(label)
        if kept_keys is not None and len(kept_keys) >= self._limit:
            better = keys < kept_keys.max()
            rows, extras, keys = rows[better], extras[better], keys[better]
            if not len(rows):
                return
        if kept_keys is not None:
            rows = np.concatenate([self._rows[label][0], rows])
            extras = np.concatenate([self._extras[label][0], extras])
            keys = np.concatenate([kept_keys, keys])
        if len(rows) > self._limit:
            smallest = np.argpartition(keys, self._limit - 1)[: self._limit]
            rows, extras, keys = rows[smallest], extras[smallest], keys[smallest]
        self._rows[label], self._extras[label], self._keys[label] = [rows], [extras], keys

    def _trim(self, label: str) -> None:
        """Cut a class that turned out to be large down to `cap` (the smallest keys stay)."""
        keys = self._keys.get(label)
        if keys is None or len(keys) <= self.cap or self.seen[label] < self.keep_all_below:
            return
        smallest = np.argpartition(keys, self.cap - 1)[: self.cap]
        self._rows[label] = [self._rows[label][0][smallest]]
        self._extras[label] = [self._extras[label][0][smallest]]
        self._keys[label] = keys[smallest]

    def kept(self, label: str) -> np.ndarray:
        self._trim(label)
        return self._joined(self._rows, label)

    def extras(self, label: str) -> np.ndarray:
        self._trim(label)
        return self._joined(self._extras, label)

    @staticmethod
    def _joined(store: dict[str, list[np.ndarray]], label: str) -> np.ndarray:
        parts = store[label]
        if len(parts) > 1:
            store[label] = parts = [np.concatenate(parts)]
        return parts[0]

    def labels(self) -> list[str]:
        return [c for c in CLASS_ORDER if c in self._rows] + sorted(set(self._rows) - set(CLASS_ORDER))


@dataclass
class Collected:
    sampler: ClassSampler
    feature_names: list[str]
    dataset_labels: Counter  # dataset label -> labelled rows in the CSVs
    unknown_labels: Counter
    header_rows: int
    label_names: list[str]  # dataset label of each LABEL_CODE
    total_rows: int  # labelled rows in the CSVs
    excluded_class_rows: Counter  # dataset label -> rows left out as a class or as a label
    benign_by_file: ClassSampler | None = None  # benign rows sampled per file, keyed by file name

    def classes(self) -> list[str]:
        found = set(self.sampler.labels())
        if self.benign_by_file is not None and self.benign_by_file.labels():
            found.add(BENIGN)
        return [c for c in CLASS_ORDER if c in found] + sorted(found - set(CLASS_ORDER))

    def _benign_parts(self, part: str) -> np.ndarray:
        files = sorted(self.benign_by_file.labels())
        return np.concatenate([getattr(self.benign_by_file, part)(name) for name in files])

    def kept(self, cls: str) -> np.ndarray:
        if cls == BENIGN and self.benign_by_file is not None:
            return self._benign_parts("kept")
        return self.sampler.kept(cls)

    def extras(self, cls: str) -> np.ndarray:
        if cls == BENIGN and self.benign_by_file is not None:
            return self._benign_parts("extras")
        return self.sampler.extras(cls)

    def seen(self, cls: str) -> int:
        if cls == BENIGN and self.benign_by_file is not None:
            return sum(self.benign_by_file.seen.values())
        return self.sampler.seen[cls]


def collect(
    files,
    max_per_class: int,
    excluded: tuple[str, ...] = (),
    exclude_classes: tuple[str, ...] = (),
    exclude_labels: tuple[str, ...] = (),
    merged: dict[str, str] | None = None,
    benign_per_file: bool = False,
) -> Collected:
    """Read and clean every file chunk by chunk, sampling rows per class.

    Every row is tagged with its position among the labelled rows (file order), its position
    among the rows of its dataset label, and a code for that label. Rows of a class in
    `exclude_classes` and rows with a label in `exclude_labels` are left out as if they were not
    in the files. `merged` renames classes after that (`{"ddos": "dos"}`). With `benign_per_file`
    the cap of the benign class is shared equally between the files: every file gives the same
    number of benign rows.
    """
    sampler = ClassSampler(max_per_class, np.random.default_rng(RANDOM_STATE), KEEP_ALL_BELOW)
    benign_by_file = None
    if benign_per_file:
        # a generator of its own, so that the rows sampled for the other classes do not depend on
        # how many benign rows a file holds
        # at least one row per file: a cap of 0 would mean "no cap" to the sampler
        per_file = max(1, max_per_class // max(len(files), 1)) if max_per_class else 0
        benign_by_file = ClassSampler(per_file, np.random.default_rng(RANDOM_STATE + 1))
    left_out_labels = {label_key(label) for label in exclude_labels}
    excluded_class_rows: Counter = Counter()
    feature_names: list[str] | None = None
    dataset_labels: Counter = Counter()
    unknown_labels: Counter = Counter()
    label_codes: dict[str, int] = {}
    header_rows = 0
    total_rows = 0
    for path in files:
        log.info("reading %s", path.name)
        first_chunk = True
        for chunk in read_chunks(path):
            if first_chunk and feature_names is not None:
                present = {str(c).strip() for c in chunk.columns} - {LABEL_COLUMN, *DROP_COLUMNS, *excluded}
                if missing := [f for f in feature_names if f not in present]:
                    log.warning("%s: missing features filled with 0: %s", path.name, missing)
                if extra := sorted(present - set(feature_names)):
                    log.warning("%s: columns not in the feature list ignored: %s", path.name, extra)
            first_chunk = False
            cleaned = clean_chunk(chunk, feature_names, excluded)
            if feature_names is None:
                feature_names = cleaned.feature_names
            if exclude_classes or left_out_labels:
                # a class is left out under its name in the dataset and under the name it is merged into
                trained_as = np.array([(merged or {}).get(c, c) for c in cleaned.attack_type], dtype=object)
                left_out = np.isin(cleaned.attack_type, exclude_classes) | np.isin(
                    trained_as, exclude_classes
                )
                if left_out_labels:
                    keys = np.array([label_key(label) for label in cleaned.raw_labels], dtype=object)
                    left_out |= np.isin(keys, sorted(left_out_labels))
                excluded_class_rows.update(cleaned.raw_labels[left_out].tolist())
                cleaned.values = cleaned.values[~left_out]
                cleaned.attack_type = cleaned.attack_type[~left_out]
                cleaned.raw_labels = cleaned.raw_labels[~left_out]
            if merged:
                attack_type = cleaned.attack_type.copy()  # pandas may hand out a read-only view
                for source, into in merged.items():
                    attack_type[attack_type == source] = into
                cleaned.attack_type = attack_type

            extras = np.zeros((len(cleaned.values), 3), dtype=np.int64)
            extras[:, POSITION] = total_rows + np.arange(len(cleaned.values))
            for raw_label in pd.unique(cleaned.raw_labels):
                rows = cleaned.raw_labels == raw_label
                extras[rows, LABEL_ORDINAL] = dataset_labels[raw_label] + np.arange(int(rows.sum()))
                extras[rows, LABEL_CODE] = label_codes.setdefault(raw_label, len(label_codes))
                dataset_labels[raw_label] += int(rows.sum())
            total_rows += len(cleaned.values)
            unknown_labels.update(cleaned.unknown_labels)
            header_rows += cleaned.header_rows
            for label in np.unique(cleaned.attack_type):
                rows = cleaned.attack_type == label
                if label == BENIGN and benign_by_file is not None:
                    benign_by_file.add(path.name, cleaned.values[rows], extras[rows])
                else:
                    sampler.add(str(label), cleaned.values[rows], extras[rows])
    return Collected(
        sampler=sampler,
        feature_names=feature_names or [],
        dataset_labels=dataset_labels,
        unknown_labels=unknown_labels,
        header_rows=header_rows,
        label_names=sorted(label_codes, key=label_codes.get),
        total_rows=total_rows,
        excluded_class_rows=excluded_class_rows,
        benign_by_file=benign_by_file,
    )


def conflicting_rows(values: np.ndarray, target: np.ndarray) -> np.ndarray:
    """True for every row whose feature vector also occurs under another class.

    Two rows have the same vector when all features are equal. Every row with such a vector is
    marked, whatever its class: none of them tells the classifier which class the vector is.
    """
    rows = np.ascontiguousarray(values, dtype=np.float32) + np.float32(0.0)  # -0.0 and 0.0 are equal
    keys = [rows[i].tobytes() for i in range(len(rows))]
    first: dict[bytes, object] = {}
    conflicting: set[bytes] = set()
    for key, cls in zip(keys, target):
        if first.setdefault(key, cls) != cls:
            conflicting.add(key)
    return np.fromiter((key in conflicting for key in keys), dtype=bool, count=len(keys))


def split_rows(
    mode: str, target: np.ndarray, extras: np.ndarray, total_rows: int, label_totals: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    """Indices of the training rows and of the test rows.

    random            stratified by dataset label, shuffled, 80/20: every label of the
                      dataset, also one with a few dozen rows, is in both parts
    random-per-class  stratified by attack_type only; the split used up to xgb-2026.11.3
    time            the first 80% of the labelled rows in file order train, the last 20% test
    time-per-label  the same cut made inside every dataset label: the first 80% of the rows of
                    a label train, its last 20% test

    `label_totals[code]` is the number of rows of a dataset label in the CSVs. The two ordered
    splits follow file order; they are a time split only as far as the files are in time order.
    """
    if mode == "random-per-class":
        train, test = train_test_split(
            np.arange(len(target)), test_size=TEST_SIZE, stratify=target, random_state=RANDOM_STATE
        )
        return train, test
    if mode == "random":
        strata = extras[:, LABEL_CODE]
        codes, counts = np.unique(strata, return_counts=True)
        single = np.isin(strata, codes[counts < 2])  # one row cannot be in both parts: it trains
        rows = np.flatnonzero(~single)
        train, test = train_test_split(
            rows, test_size=TEST_SIZE, stratify=strata[rows], random_state=RANDOM_STATE
        )
        return np.concatenate([train, np.flatnonzero(single)]), test
    if mode == "time":
        is_train = extras[:, POSITION] < (1 - TEST_SIZE) * total_rows
    elif mode == "time-per-label":
        is_train = extras[:, LABEL_ORDINAL] < (1 - TEST_SIZE) * label_totals[extras[:, LABEL_CODE]]
    else:
        raise ValueError(f"unknown split: {mode}")
    return np.flatnonzero(is_train), np.flatnonzero(~is_train)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dataset", default="cse-cic-ids2018", help="folder name under ml/data/")
    p.add_argument(
        "--files",
        nargs="+",
        default=["*.csv"],
        metavar="PATTERN",
        help='patterns of the CSV files to read in the dataset folder, e.g. "Thursday-15-02*" to '
        "prepare one capture day (default: every CSV)",
    )
    p.add_argument(
        "--exclude-files",
        nargs="+",
        default=[],
        metavar="PATTERN",
        help='patterns of CSV files to leave out, e.g. "Friday-02-03*" to train without one capture day',
    )
    p.add_argument(
        "--exclude-class",
        action="append",
        default=[],
        choices=[c for c in CLASS_ORDER if c != BENIGN],
        help="leave out every row of this attack class (may be given more than once)",
    )
    p.add_argument(
        "--max-per-class",
        type=int,
        default=200_000,
        help=f"row cap per class, 0 = no cap; a class with fewer than {KEEP_ALL_BELOW} rows is always kept whole",
    )
    p.add_argument(
        "--split",
        choices=SPLITS,
        default="random",
        help="random: 80/20 stratified by dataset label (default); random-per-class: 80/20 stratified "
        "by class only; time: first 80%% of the rows in file order train, last 20%% test; "
        "time-per-label: the same cut inside every dataset label",
    )
    p.add_argument(
        "--keep-shortcuts",
        action="store_true",
        help="keep the shortcut features that are excluded by default: " + ", ".join(EXCLUDED_FEATURES),
    )
    merged_text = ", ".join(f"{a} into {b}" for a, b in MERGED_CLASSES.items())
    p.add_argument("--keep-ddos", action="store_true", help=f"do not merge classes ({merged_text})")
    p.add_argument(
        "--keep-slowhttptest",
        action="store_true",
        help="keep the labels that are left out by default: " + ", ".join(EXCLUDED_LABELS),
    )
    p.add_argument(
        "--keep-infiltration",
        action="store_true",
        help="keep the classes that are left out by default: " + ", ".join(EXCLUDED_CLASSES),
    )
    p.add_argument(
        "--pooled-benign",
        action="store_true",
        help="one sample of benign rows over all files instead of the same number from every file",
    )
    p.add_argument(
        "--drop-conflicts",
        action="store_true",
        help="mark the training rows whose feature vector occurs under more than one class, so that "
        "the classifier is not fitted on them (off by default: it was measured to do harm)",
    )
    p.add_argument(
        "--keep-conflicts",
        action="store_true",
        help="do not mark those rows; this is the default, the flag is kept for older commands",
    )
    p.add_argument(
        "--as-dataset",
        action="store_true",
        help="turns the class configuration off: the classes and the sampling used up to xgb-2026.11.5",
    )
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

    source = DATA_DIR / args.dataset
    files = select_files(source, args.files, args.exclude_files) if source.is_dir() else []
    if not files:
        wanted = " ".join(args.files)
        raise SystemExit(f"no CSV files matching {wanted!r} in {source} - see docs/datasets.md")

    excluded = () if args.keep_shortcuts else EXCLUDED_FEATURES
    merged = {} if args.as_dataset or args.keep_ddos else dict(MERGED_CLASSES)
    excluded_labels = () if args.as_dataset or args.keep_slowhttptest else EXCLUDED_LABELS
    default_classes = () if args.as_dataset or args.keep_infiltration else EXCLUDED_CLASSES
    excluded_classes = tuple(dict.fromkeys([*default_classes, *args.exclude_class]))
    benign_per_file = not (args.as_dataset or args.pooled_benign)
    drop_conflicts = (DROP_CONFLICTS or args.drop_conflicts) and not (args.as_dataset or args.keep_conflicts)
    data = collect(
        files, args.max_per_class, excluded, excluded_classes, excluded_labels, merged, benign_per_file
    )
    feature_names = data.feature_names
    if data.header_rows:
        log.info("dropped %d repeated header rows", data.header_rows)
    for label, rows in sorted(data.unknown_labels.items()):
        log.warning("unknown label %r: dropped %d rows", label, rows)

    labels = data.classes()
    for label in [c for c in labels if len(data.kept(c)) < 2]:
        log.warning("class %s has fewer than 2 rows and cannot be split: dropped", label)
        labels.remove(label)
    if not labels:
        raise SystemExit("no labelled rows found")

    values = np.concatenate([data.kept(c) for c in labels])
    extras = np.concatenate([data.extras(c) for c in labels])
    target = np.concatenate([np.full(len(data.kept(c)), c, dtype=object) for c in labels])
    label_names = np.array(data.label_names, dtype=object)
    label_totals = np.array([data.dataset_labels[name] for name in data.label_names], dtype=np.int64)
    train_idx, test_idx = split_rows(args.split, target, extras, data.total_rows, label_totals)
    if not len(train_idx) or not len(test_idx):
        raise SystemExit(f"the {args.split} split leaves no rows for training or for the test")

    # training rows whose feature vector occurs under more than one class: marked, not removed,
    # because the validation rows are taken from train.parquet and must stay as they are
    conflicts = conflicting_rows(values[train_idx], target[train_idx]) if drop_conflicts else None
    train_label_codes = extras[train_idx, LABEL_CODE]
    conflicts_by_label = (
        {}
        if conflicts is None
        else {
            str(label_names[code]): int(conflicts[train_label_codes == code].sum())
            for code in np.unique(train_label_codes)
        }
    )

    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    for name, idx in (("train", train_idx), ("test", test_idx)):
        frame = pd.DataFrame(values[idx], columns=feature_names)
        frame[TARGET_COLUMN] = target[idx]
        frame[DATASET_LABEL_COLUMN] = label_names[extras[idx, LABEL_CODE]]
        if name == "train" and conflicts is not None:
            frame[CONFLICT_COLUMN] = conflicts
        frame.to_parquet(PROCESSED_DIR / f"{name}.parquet", index=False)
    meta = {
        "features": feature_names,
        "excluded_features": list(excluded),
        "split": args.split,
        "dataset": args.dataset,
        "files": [f.name for f in files],
        "excluded_classes": list(excluded_classes),
    }
    if not args.as_dataset:
        # the class configuration; a split written with --as-dataset has the keys it always had
        meta.update(
            {
                "merged_classes": merged,
                "excluded_labels": list(excluded_labels),
                "benign_sampling": "per-file" if benign_per_file else "pooled",
                "drop_conflicts": drop_conflicts,
                "conflicting_training_rows": conflicts_by_label,
            }
        )
    write_json(PROCESSED_DIR / "feature_list.json", meta)

    print(f"\nfiles read: {len(files)}   features: {len(feature_names)}   split: {args.split}")
    print("excluded shortcut features: " + (", ".join(excluded) if excluded else "none (--keep-shortcuts)"))
    if merged:
        print("merged classes: " + ", ".join(f"{a} into {b}" for a, b in merged.items()))
    if excluded_classes or excluded_labels:
        left_out = ", ".join(f"{label} ({rows})" for label, rows in sorted(data.excluded_class_rows.items()))
        named = ", ".join([*excluded_classes, *(f"label {label}" for label in excluded_labels)])
        print(f"excluded classes: {named} - rows left out: {left_out or 'none found'}")
    if benign_per_file:
        per_file = {
            name: len(data.benign_by_file.kept(name)) for name in sorted(data.benign_by_file.labels())
        }
        counts = sorted(set(per_file.values()))
        print(
            f"benign rows per file: {counts[0] if len(counts) == 1 else per_file} from each of {len(per_file)} files"
        )
    train_labels = Counter(extras[train_idx, LABEL_CODE].tolist())
    test_labels = Counter(extras[test_idx, LABEL_CODE].tolist())
    print("\nDataset labels")
    print(
        text_table(
            ["dataset label", "attack_type", "rows in CSVs", "train", "test"],
            [
                [
                    name,
                    model_class(name, merged),
                    data.dataset_labels[name],
                    train_labels[code],
                    test_labels[code],
                ]
                for code, name in sorted(enumerate(data.label_names), key=lambda item: item[1])
            ],
        )
    )
    train_counts, test_counts = Counter(target[train_idx]), Counter(target[test_idx])
    print("\nClass counts")
    print(
        text_table(
            ["attack_type", "rows in CSVs", "kept", "train", "test"],
            [[c, data.seen(c), len(data.kept(c)), train_counts[c], test_counts[c]] for c in labels]
            + [
                [
                    "total",
                    sum(data.seen(c) for c in data.classes()),
                    len(target),
                    len(train_idx),
                    len(test_idx),
                ]
            ],
        )
    )
    if conflicts is not None:
        print("\nTraining rows whose feature vector occurs under more than one class (not used for fitting)")
        print(
            text_table(
                ["dataset label", "attack_type", "training rows", "marked", "share"],
                [
                    [
                        name,
                        model_class(name, merged),
                        train_labels[code],
                        conflicts_by_label.get(name, 0),
                        conflicts_by_label.get(name, 0) / train_labels[code],
                    ]
                    for code, name in sorted(enumerate(data.label_names), key=lambda item: item[1])
                    if train_labels[code]
                ]
                + [["total", "", len(train_idx), int(conflicts.sum()), float(conflicts.mean())]],
            )
        )
    for c in labels:
        if not train_counts[c]:
            log.warning("class %s has no training rows with the %s split", c, args.split)
        if not test_counts[c]:
            log.warning("class %s has no test rows with the %s split: it cannot be evaluated", c, args.split)
    print(f"\nwrote {PROCESSED_DIR / 'train.parquet'}, test.parquet and feature_list.json")


if __name__ == "__main__":
    main()
