from agents.threat_detection.features import build_feature_vector, numeric_features

NAMES = ["Dst Port", "Flow Duration", "Tot Fwd Pkts", "Flow Byts/s"]


def test_values_follow_the_order_of_features_json():
    features = {"Flow Byts/s": 7730.4, "Dst Port": 80, "Tot Fwd Pkts": 12, "Flow Duration": 842000}
    x = build_feature_vector(features, NAMES)
    assert x.shape == (1, 4)
    assert x[0].tolist() == [80.0, 842000.0, 12.0, 7730.4]  # values exactly as sent


def test_missing_features_are_zero():
    x = build_feature_vector({"Dst Port": 443}, NAMES)
    assert x[0].tolist() == [443.0, 0.0, 0.0, 0.0]


def test_features_not_in_the_model_are_ignored():
    x = build_feature_vector({"Dst Port": 22, "Some New Feature": 9, "Label": "Benign"}, NAMES)
    assert x[0].tolist() == [22.0, 0.0, 0.0, 0.0]


def test_values_that_are_not_finite_numbers_are_zero():
    features = {
        "Dst Port": "80",  # numeric text is accepted
        "Flow Duration": float("inf"),
        "Tot Fwd Pkts": None,
        "Flow Byts/s": "Infinity",
    }
    assert build_feature_vector(features, NAMES)[0].tolist() == [80.0, 0.0, 0.0, 0.0]
    assert (
        build_feature_vector({"Dst Port": float("nan"), "Flow Duration": "abc"}, NAMES)[0].tolist()
        == [0.0] * 4
    )
    assert build_feature_vector({"Dst Port": 1e300, "Flow Duration": True}, NAMES)[0].tolist() == [0.0] * 4


def test_features_that_are_not_an_object_give_zeros():
    for features in (None, [], "x", 3):
        assert build_feature_vector(features, NAMES)[0].tolist() == [0.0] * 4


def test_numeric_features_keeps_only_finite_numbers():
    features = {
        "Dst Port": 80,
        "Flow Byts/s": float("inf"),
        "Flow Pkts/s": float("nan"),
        "Label": "Bot",
        "x": "1.5",
    }
    assert numeric_features(features) == {"Dst Port": 80.0, "x": 1.5}
    assert numeric_features(None) == {}
