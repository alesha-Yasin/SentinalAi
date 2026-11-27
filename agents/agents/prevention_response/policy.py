"""Response policy: confidence tiers, whitelist and rollback (docs/alert_format.md section 4)."""

import ipaddress

from agents.common.settings import settings


def decide(confidence: float, target_ip: str, whitelist: list[str]) -> str:
    """Return BLOCK / THROTTLE / ALERT_ONLY for an incident."""
    for net in whitelist:
        if ipaddress.ip_address(target_ip) in ipaddress.ip_network(net, strict=False):
            return "ALERT_ONLY"
    if confidence >= settings.high_conf_threshold:
        return "BLOCK"
    if confidence >= settings.medium_conf_threshold:
        return "THROTTLE"
    return "ALERT_ONLY"


def firewall_command(action: str, ip: str, revert: bool = False) -> list[str]:
    """iptables command for the action. With SENTINEL_DRY_RUN the caller only logs it."""
    op = "-D" if revert else "-I"
    if action == "BLOCK":
        return ["iptables", op, "INPUT", "-s", ip, "-j", "DROP"]
    if action == "THROTTLE":
        return ["iptables", op, "INPUT", "-s", ip, "-m", "limit", "--limit", "10/second", "-j", "ACCEPT"]
    return []
