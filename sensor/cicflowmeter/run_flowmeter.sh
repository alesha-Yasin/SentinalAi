#!/usr/bin/env bash
# Run CICFlowMeter in live mode on an interface and write flow CSVs for the Traffic Monitoring Agent.
# usage: run_flowmeter.sh <interface> [output_dir]
set -euo pipefail
IFACE="${1:?interface required}"
OUT="${2:-/var/log/cicflowmeter}"
mkdir -p "$OUT"
# TODO: adjust the path to your CICFlowMeter installation
cd /opt/CICFlowMeter && sudo ./gradlew exeCMD --args="$IFACE $OUT"
