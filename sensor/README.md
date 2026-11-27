# Sensor host (Ubuntu VM 192.168.56.30)

1. Install Snort 3 and enable JSON alert output (`alert_json`) to `/var/log/snort/alert_json.txt`.
2. Install CICFlowMeter (Java) and run `cicflowmeter/run_flowmeter.sh <interface>` so that flow CSV
   files are written to `/var/log/cicflowmeter/`.
3. Put the capture interface in promiscuous mode and point `SENSOR_INTERFACE` in `.env` at it.
4. Start the agents (`make agents`). The Traffic Monitoring Agent tails both outputs.

`snort/local.rules` holds project-specific signatures (empty placeholder). Community rules are not
committed; follow the Snort documentation to download them on the sensor.
