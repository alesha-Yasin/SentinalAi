"""Feature handling for the detection models."""

import math

import numpy as np

FLOAT32_MAX = float(np.finfo(np.float32).max)


def _finite(value) -> float | None:
    """The value as a finite float that fits float32, or None."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) and abs(number) <= FLOAT32_MAX else None


def build_feature_vector(features, feature_names: list[str]) -> np.ndarray:
    """Row vector (1 x n) in the order of features.json.

    A feature that is missing, not a number or not finite is 0, the value training uses for
    'Infinity' / NaN cells of the dataset. The values stay as sent (float64) so that alerts
    report them unchanged; the models convert to float32 themselves, as in training.
    """
    row = np.zeros((1, len(feature_names)), dtype=np.float64)
    if not isinstance(features, dict):
        return row
    for index, name in enumerate(feature_names):
        number = _finite(features.get(name))
        if number is not None:
            row[0, index] = number
    return row


def numeric_features(features) -> dict[str, float]:
    """The feature map without values that are not finite numbers (safe to store as JSON)."""
    if not isinstance(features, dict):
        return {}
    cleaned = {}
    for name, value in features.items():
        number = _finite(value)
        if number is not None:
            cleaned[str(name)] = number
    return cleaned
