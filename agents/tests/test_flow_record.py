from datetime import datetime, timezone

from agents.common.flow_record import flow_record_from_cic_row

NOW = datetime(2026, 10, 27, 10, 15, 2, tzinfo=timezone.utc)
ROW = {
    "Dst Port": 80,
    "Protocol": 6,
    "Timestamp": "14/02/2018 08:31:01",
    "Flow Duration": 842000,
    "Tot Fwd Pkts": 12,
    "Tot Bwd Pkts": 9,
    "TotLen Fwd Pkts": 5310,
    "TotLen Bwd Pkts": 1204.0,
    "Flow Byts/s": 7730.4,
    "Flow Pkts/s": float("inf"),
    "Fwd IAT Std": float("nan"),
    "Label": "Benign",
}
FLOW_RECORD_FIELDS = {
    "flow_id",
    "sensor_id",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "start_time",
    "duration_ms",
    "packets_in",
    "packets_out",
    "bytes_in",
    "bytes_out",
    "features",
    "snort_alerts",
}


def convert(row, **kwargs):
    kwargs.setdefault("default_src_ip", "192.168.56.10")
    kwargs.setdefault("default_dst_ip", "192.168.56.20")
    return flow_record_from_cic_row(row, sensor_id="replay", sequence=17, now=NOW, **kwargs)


def test_record_has_exactly_the_flow_record_fields():
    record = convert(ROW)
    assert set(record) == FLOW_RECORD_FIELDS
    assert record["flow_id"] == f"replay-{int(NOW.timestamp() * 1000)}-17"
    assert record["sensor_id"] == "replay"
    assert record["start_time"] == "2026-10-27T10:15:02Z"
    assert record["snort_alerts"] == []


def test_counters_and_addresses():
    record = convert(ROW)
    assert record["dst_port"] == 80
    assert record["protocol"] == "tcp"
    assert record["duration_ms"] == 842  # Flow Duration is in microseconds
    assert (record["packets_out"], record["packets_in"]) == (12, 9)
    assert (record["bytes_out"], record["bytes_in"]) == (5310, 1204)
    assert (record["src_ip"], record["dst_ip"], record["src_port"]) == ("192.168.56.10", "192.168.56.20", 0)


def test_feature_names_are_unchanged_and_values_are_numbers():
    features = convert(ROW)["features"]
    assert features["Flow Byts/s"] == 7730.4
    assert features["Dst Port"] == 80 and features["Protocol"] == 6
    assert features["TotLen Bwd Pkts"] == 1204
    assert "Label" not in features and "Timestamp" not in features
    # cells that are not finite numbers are left out; the agent scores them as 0
    assert "Flow Pkts/s" not in features and "Fwd IAT Std" not in features


def test_addresses_from_the_csv_are_used_when_present():
    row = {
        **ROW,
        "Flow ID": "a-b-1-2-6",
        "Src IP": "172.31.69.25",
        "Src Port": "51322",
        "Dst IP": "18.219.193.20",
    }
    record = convert(row)
    assert (record["src_ip"], record["src_port"], record["dst_ip"]) == (
        "172.31.69.25",
        51322,
        "18.219.193.20",
    )
    assert not {"Flow ID", "Src IP", "Src Port", "Dst IP"} & set(record["features"])


def test_text_cells_and_other_protocols():
    row = {
        "Dst Port": "53",
        "Protocol": "17",
        "Flow Duration": "Infinity",
        "Tot Fwd Pkts": "abc",
        "Label": "Bot",
    }
    record = convert(row)
    assert record["protocol"] == "udp"
    assert record["dst_port"] == 53
    assert record["duration_ms"] == 0
    assert record["features"] == {"Dst Port": 53, "Protocol": 17}
    assert convert({"Protocol": 0, "Label": "Benign"})["protocol"] == "0"
    assert convert({"Label": "Benign"})["protocol"] == "unknown"
