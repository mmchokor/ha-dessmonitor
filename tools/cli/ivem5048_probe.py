"""One-shot, read-only Felicity IVEM5048 probe using the Eybond callback."""

from __future__ import annotations

import argparse
import asyncio
import re
import signal
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from typing import Any

from local_probe import _load_local_module, _write_private_report

MODBUS = _load_local_module("modbus")
PROTOCOL = _load_local_module("protocol")
PRIMARY = (258, 1)
ALTERNATE = (1, 255)
UNIT = 1
IDENTITY = (0x0050, 0x0408)
IDENTITY_READS = {(0xF800, 2), (0xF800, 1), (0xF801, 1)}
IDENTITY_LIMIT = 6
DEADLINE = 110
CALLBACK_TIMEOUT = 15
REQUEST_TIMEOUT = 2
CLEANUP_TIMEOUT = 3
SNAPSHOT_INTERVAL = 5

# Contiguous documented fields only. Field tuples are name, unit, signed, divisor.
TELEMETRY = {
    (0x1101, 2): (
        ("operating_mode", None, False, 1),
        ("charging_stage", None, False, 1),
    ),
    (0x1104, 1): (("power_flow", None, False, 1),),
    (0x1117, 1): (("grid_voltage", "V", False, 10),),
    (0x1119, 1): (("grid_frequency", "Hz", False, 100),),
    (0x1108, 3): (
        ("battery_voltage", "V", False, 100),
        ("battery_current", "A", True, 1),
        ("battery_power", "W", True, 1),
    ),
    (0x1111, 1): (("ac_output_voltage", "V", False, 10),),
    (0x111E, 2): (
        ("ac_output_active_power", "W", True, 1),
        ("ac_output_apparent_power", "VA", False, 1),
    ),
    (0x1126, 1): (("pv_voltage", "V", False, 10),),
    (0x112A, 1): (("pv_power", "W", True, 1),),
    (0xF80B, 1): (("cpu1_firmware_word", None, False, 1),),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Probe:
    def __init__(self, send, report: dict[str, Any]) -> None:
        self.send = send
        self.report = report
        self.route: tuple[int, int] | None = None
        self.identity_requests = 0
        self.telemetry_requests = 0

    async def read(self, route, register, count, *, snapshot=None):
        block = (register, count)
        if snapshot is None:
            if (
                self.route is not None
                or route not in (PRIMARY, ALTERNATE)
                or block not in IDENTITY_READS
                or self.identity_requests >= IDENTITY_LIMIT
            ):
                raise ValueError("identity query outside the probe allowlist or budget")
            self.identity_requests += 1
        else:
            if (
                self.route is None
                or route != self.route
                or block not in TELEMETRY
                or snapshot not in (1, 2, 3)
                or self.telemetry_requests >= 3 * len(TELEMETRY)
            ):
                raise ValueError("telemetry query outside the verified route or budget")
            self.telemetry_requests += 1

        request = MODBUS.build_read_holding_request(UNIT, register, count)
        entry = {
            "timestamp_utc": utc_now(),
            "outer_tunnel_code": route[0],
            "outer_collector_address": route[1],
            "inner_modbus_unit": UNIT,
            "snapshot": snapshot,
            "function_code": 3,
            "start_register": register,
            "register_count": count,
            "request_hex": request.hex(" "),
            "response_hex": None,
            "response_length": None,
            "response_function_code": None,
            "exception_code": None,
            "crc_valid": None,
            "raw_registers": None,
        }
        self.report["queries"].append(entry)
        started = monotonic()
        try:
            response = await self.send(
                request, device_code=route[0], device_address=route[1]
            )
            entry["response_length"] = len(response)
            # An unexpected payload can carry identifiers unrelated to the read.
            if len(response) <= 5 + count * 2 and not re.search(
                rb"[ -~]{6,}", response
            ):
                entry["response_hex"] = response.hex(" ")
            else:
                entry["response_hex_withheld"] = True
            if len(response) >= 2:
                entry["response_function_code"] = response[1]
            if len(response) >= 5:
                entry["crc_valid"] = MODBUS.crc16_modbus(
                    response[:-2]
                ) == int.from_bytes(response[-2:], "little")
            words = MODBUS.parse_read_holding_response(
                response, slave_address=UNIT, register_count=count
            )
        except MODBUS.ModbusError as err:
            entry["exception_code"] = err.details.get("exception_code")
            entry["outcome"] = err.reason or "invalid_response"
            entry["validation_error"] = str(err)
            return None, entry["exception_code"]
        except PROTOCOL.ProtocolError as err:
            entry["outcome"] = err.reason or "transport_protocol_error"
            entry["response_length"] = err.details.get("response_bytes")
            return None, None
        except (TimeoutError, OSError) as err:
            entry["outcome"] = (
                "timeout" if isinstance(err, TimeoutError) else "connection_error"
            )
            return None, None
        except asyncio.CancelledError:
            entry["outcome"] = "cancelled"
            raise
        else:
            entry["response_hex"] = response.hex(" ")
            entry.pop("response_hex_withheld", None)
            entry["raw_registers"] = list(words)
            entry["outcome"] = "ok"
            return words, None
        finally:
            entry["latency_ms"] = round((monotonic() - started) * 1000)

    async def collect(self, snapshots: int) -> None:
        if snapshots not in (1, 2, 3):
            raise ValueError("expected between one and three snapshots")
        for route in (PRIMARY, ALTERNATE):
            words, exception = await self.read(route, 0xF800, 2)
            if exception == 2:
                device_type, _ = await self.read(route, 0xF800, 1)
                subtype, _ = await self.read(route, 0xF801, 1)
                if device_type is not None and subtype is not None:
                    words = device_type + subtype
            if words == IDENTITY:
                self.route = route
                break
        if self.route is None:
            self.report["status"] = "identity_unverified"
            return
        self.report["identity_verified"] = True
        self.report["verified_route"] = {
            "outer_tunnel_code": self.route[0],
            "outer_collector_address": self.route[1],
            "inner_modbus_unit": UNIT,
        }
        complete = True
        for index in range(snapshots):
            started = monotonic()
            snapshot = {"timestamp_utc": utc_now(), "values": {}}
            self.report["snapshots"].append(snapshot)
            for (register, count), fields in TELEMETRY.items():
                words, _ = await self.read(
                    self.route, register, count, snapshot=index + 1
                )
                if words is None:
                    complete = False
                    continue
                for raw, (name, unit, signed, divisor) in zip(
                    words, fields, strict=True
                ):
                    value = MODBUS.to_signed_16(raw) if signed else raw
                    snapshot["values"][name] = {
                        "raw": raw,
                        "value": value / divisor if divisor != 1 else value,
                        "unit": unit,
                    }
            if index + 1 < snapshots:
                await asyncio.sleep(max(0, SNAPSHOT_INTERVAL - (monotonic() - started)))
        self.report["status"] = "complete" if complete else "partial"


async def _cleanup(report, name, stop):
    try:
        async with asyncio.timeout(CLEANUP_TIMEOUT):
            await stop()
    except Exception as err:
        report["cleanup"][name] = type(err).__name__
    else:
        report["cleanup"][name] = "stopped"


async def run_probe(args, report) -> None:
    if not args.confirm_callback:
        raise ValueError("temporary redirection requires --confirm-callback")
    if type(args.inverter_address) is not int or args.inverter_address != UNIT:
        raise ValueError("this probe is restricted to inverter address 1")
    if args.snapshots not in (1, 2, 3):
        raise ValueError("expected between one and three snapshots")
    report.update(
        report_version=1,
        started_utc=utc_now(),
        status="failed",
        identity_verified=False,
        expected_identity=list(IDENTITY),
        queries=[],
        snapshots=[],
        connection={"listener": "not_started", "callback": "not_received"},
        cleanup={
            "announcer": "not_started",
            "listener": "not_started",
            "cloud_recovery": "unverified",
        },
    )
    ready = asyncio.get_running_loop().create_future()

    async def on_ready(identity):
        if not ready.done():
            ready.set_result(identity)

    server = _load_local_module("server").CollectorServer(
        host=args.listen_ip,
        port=args.tcp_port,
        allowed_peer_ip=args.collector_ip,
        request_timeout=REQUEST_TIMEOUT,
        on_ready=on_ready,
    )
    try:
        async with AsyncExitStack() as cleanup:
            cleanup.push_async_callback(_cleanup, report, "listener", server.stop)
            async with asyncio.timeout(DEADLINE):
                await server.start()
                report["connection"]["listener"] = "started"
                announcer = _load_local_module("announcer").CollectorAnnouncer(
                    server_ip=args.listen_ip,
                    server_port=server.listening_port,
                    collector_ip=args.collector_ip,
                    collector_udp_port=58899,
                )
                async with AsyncExitStack() as announcements:
                    announcements.push_async_callback(
                        _cleanup, report, "announcer", announcer.stop
                    )
                    await announcer.start()
                    async with asyncio.timeout(CALLBACK_TIMEOUT):
                        identity = await ready
                    report["connection"].update(
                        callback="received",
                        reported_tunnel_code=identity.reported_device_code,
                    )
                if report["cleanup"]["announcer"] != "stopped":
                    report["error"] = "announcer_cleanup_failed"
                    return
                await Probe(server.send_command, report).collect(args.snapshots)
    except asyncio.CancelledError:
        report["status"] = "cancelled"
        raise
    except Exception as err:
        report["error"] = type(err).__name__
        if isinstance(err, TimeoutError):
            report["status"] = (
                "callback_timeout"
                if report["connection"]["callback"] == "not_received"
                else "deadline_exceeded"
            )
    finally:
        if (
            report["cleanup"]["listener"] != "stopped"
            and report["status"] == "complete"
        ):
            report["status"] = "cleanup_failed"
        report["finished_utc"] = utc_now()


async def _run_cli(args, report):
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, asyncio.current_task().cancel)
    await run_probe(args, report)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-ip", required=True)
    parser.add_argument("--collector-ip", required=True)
    parser.add_argument("--tcp-port", type=int, default=8899)
    parser.add_argument("--inverter-address", type=int, choices=(UNIT,), default=UNIT)
    parser.add_argument("--snapshots", type=int, choices=(1, 2, 3), default=3)
    parser.add_argument("--confirm-callback", action="store_true", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.tcp_port <= 65535:
        parser.error("TCP port must be between 1 and 65535")
    network = _load_local_module("network")
    try:
        args.listen_ip = network.normalize_local_ipv4(args.listen_ip)
        args.collector_ip = network.normalize_local_ipv4(args.collector_ip)
    except ValueError:
        parser.error("listen and collector IPs must be private IPv4 addresses")
    # Check the report path before requesting a callback.
    report: dict[str, Any] = {"status": "not_started"}
    _write_private_report(args.output, report)
    try:
        asyncio.run(_run_cli(args, report))
    except (KeyboardInterrupt, asyncio.CancelledError):
        report["status"] = "cancelled"
    finally:
        _write_private_report(args.output, report)
    print(f"Probe status: {report['status']}. JSON report: {args.output}")
    if report["status"] == "cancelled":
        return 130
    return 0 if report["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
