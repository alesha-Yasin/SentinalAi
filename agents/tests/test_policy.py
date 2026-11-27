from agents.prevention_response.policy import decide, firewall_command


def test_tiers():
    assert decide(0.95, "10.0.0.5", []) == "BLOCK"
    assert decide(0.75, "10.0.0.5", []) == "THROTTLE"
    assert decide(0.40, "10.0.0.5", []) == "ALERT_ONLY"


def test_whitelist_wins():
    assert decide(0.99, "192.168.56.30", ["192.168.56.30/32"]) == "ALERT_ONLY"


def test_revert_command():
    assert firewall_command("BLOCK", "10.0.0.5", revert=True)[1] == "-D"
