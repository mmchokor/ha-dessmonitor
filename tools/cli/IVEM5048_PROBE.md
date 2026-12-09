# Felicity IVEM5048 diagnostic probe

This standalone tool needs Python 3.11 or newer and no third-party packages. It performs Modbus RTU function `0x03` reads over the existing Eybond callback transport. It checks the Felicity 5048 device type and subtype before reading telemetry. It tries outer route `258/1` first and then `1/255`. The inner Modbus address is always `1`. An illegal-address exception on the combined identity read allows two single-register reads on that route. At most six identity requests and thirty telemetry requests can reach the collector.

The allowlist follows the [Felicity high-frequency inverter protocol, pages 1–2](https://github.com/syssi/esphome-pipsolar/files/11396633/20210608B.1.1.pdf). The probe reads ten documented register blocks per snapshot. It keeps mode, power-flow flags, charging stage, and the CPU1 firmware word as numeric diagnostic values. The register map used here supplies no verified BMS SOC or energy counters.

## Before running

- Disable the DessMonitor HA entry if it owns a local session, or temporarily switch the entry to **Cloud API** and reload it. Stop any other local client or watchdog that redirects this collector. A free TCP port alone cannot confirm that another host is not redirecting the collector.
- Verify TCP port 8899 is free with `sudo ss -ltnp 'sport = :8899'`. Allow the collector to reach this port on the LAN and the server to reach the collector on UDP 58899. The probe binds before sending any redirects, and the existing listener restricts the incoming peer to the configured collector IP.
- `--confirm-callback` authorizes a temporary collector callback redirect and can interrupt cloud reporting. The probe sends no settings commands.

## Run on Ubuntu

From the extracted archive directory, enter the two private LAN addresses when prompted:

```sh
read -r -p "Home Assistant host IP: " HOST_IP
read -r -p "Collector IP: " COLLECTOR_IP
mkdir -p "$HOME/ivem5048-diagnostics"
chmod 700 "$HOME/ivem5048-diagnostics"
python3 tools/cli/ivem5048_probe.py \
  --listen-ip "$HOST_IP" \
  --collector-ip "$COLLECTOR_IP" \
  --tcp-port 8899 \
  --inverter-address 1 \
  --snapshots 3 \
  --confirm-callback \
  --output "$HOME/ivem5048-diagnostics/ivem5048-probe.json"
```

The callback wait is 15 seconds. The transport gives a request 2 seconds for a reply, with its existing bounded grace for a known late reply. The overall probing deadline is 110 seconds, plus up to two 3-second cleanup timeouts. Snapshots start about five seconds apart when all reads fit in that interval. A slower snapshot finishes before the next can start. Ctrl+C and SIGTERM trigger cleanup and write the incomplete report. Exit code 0 indicates a complete probe, 1 indicates an unsuccessful or partial probe, and 130 indicates interruption.

## After running

The probe stops sending announcements and closes its collector connection and listener. The repository has no command to restore the vendor cloud endpoint or read back the collector's original destination. Recovery depends on the collector firmware resuming its normal session after the local callback closes. Leave competing local clients disabled and check for a **new SmartESS sample timestamp** and a fresh DessMonitor cloud reading. If updates do not resume, follow the collector vendor's normal reconnect procedure. A collector-only restart may be appropriate if its vendor procedure permits it. Keep inverter and battery settings intact. Restore the HA entry's prior mode only after this check. Cloud recovery is reported as unverified because the tool does not contact the vendor app or API.

The JSON is written with mode `0600`. It records valid response bytes and may withhold unexpected payload hex that could contain identifying text. The report omits network addresses, product numbers, and serial numbers. Retrieve it from a workstation using SSH, replacing `YOUR_USER` with the Ubuntu login and setting `HOST_IP` to the server address on that workstation:

```sh
scp "YOUR_USER@$HOST_IP":ivem5048-diagnostics/ivem5048-probe.json ./
```
