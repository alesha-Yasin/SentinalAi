# Laboratory testbed (methodology)

Isolated VirtualBox **host-only** network (`192.168.56.0/24`, no internet route).

| VM | OS | Role | IP |
|---|---|---|---|
| attacker | Kali Linux | generates test traffic with standard tools under supervision | 192.168.56.10 |
| victim | Ubuntu Server + DVWA (Docker) | target web application and services | 192.168.56.20 |
| sensor / engine | Ubuntu Server | Snort 3, CICFlowMeter, SentinelAI agents, PostgreSQL, Redis, backend, dashboard | 192.168.56.30 |

* The sensor interface is in promiscuous mode ("Allow All" in VirtualBox) so it sees traffic between
  attacker and victim; the response agent applies `iptables` rules on the sensor/gateway VM.
* Traffic categories used for evaluation: port scan, brute force (SSH / web login), DoS, web attacks
  against DVWA (SQL injection, XSS), and botnet-like beaconing replayed from public datasets.
  Exact tooling and commands are documented in the lab notebook kept with the supervisor, not in
  this repository.
* Dataset replay: `scripts/replay_pcap.py` feeds CSE-CIC-IDS2018 / CIC-IDS2017 / UNSW-NB15 flows
  into the pipeline for repeatable tests without live attacks.
* Baselines for comparison: Snort-only on the same traffic; Wazuh + Suricata on the same traffic.

Metrics recorded per run: precision, recall, F1, false-positive rate (per class and overall),
detection latency (flow end -> alert), response time (alert -> action), explanation latency.
