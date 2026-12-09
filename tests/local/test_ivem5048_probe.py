"""Offline safety and protocol checks for the standalone Felicity probe."""

from __future__ import annotations

import asyncio
import importlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest


@pytest.fixture
def cli(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "tools" / "cli"))
    return importlib.import_module("ivem5048_probe")


def report():
    return {"queries": [], "snapshots": [], "identity_verified": False}


def frame(cli, payload):
    return payload + cli.MODBUS.crc16_modbus(payload).to_bytes(2, "little")


def reply(cli, *words):
    return cli.MODBUS.build_read_holding_response(1, list(words))


def exception(cli):
    return frame(cli, b"\x01\x83\x02")


def success(cli, request, **route):
    assert request[:2] == b"\x01\x03"
    register = int.from_bytes(request[2:4], "big")
    count = int.from_bytes(request[4:6], "big")
    if register == 0xF800:
        return reply(cli, *cli.IDENTITY)
    assert (register, count) in cli.TELEMETRY
    if register == 0x1108:
        return reply(cli, 5328, 0xFFF9, 0xFE66)
    return reply(cli, *([0] * count))


async def test_identity_and_telemetry(cli):
    result = report()
    send = AsyncMock(side_effect=lambda *a, **kw: success(cli, *a, **kw))
    await cli.Probe(send, result).collect(1)
    assert result["identity_verified"]
    assert result["status"] == "complete"
    assert len(result["queries"]) == 11
    assert result["queries"][0]["request_hex"] == "01 03 f8 00 00 02 f5 6b"
    assert result["queries"][0]["response_hex"] == "01 03 04 00 50 04 08 f9 24"
    assert result["queries"][0]["crc_valid"] is True
    assert result["queries"][0]["response_length"] == 9
    assert result["queries"][0]["raw_registers"] == [0x50, 0x408]
    assert all(
        call.kwargs == {"device_code": 258, "device_address": 1}
        for call in send.await_args_list
    )
    values = result["snapshots"][0]["values"]
    assert values["grid_voltage"] == {"raw": 0, "value": 0, "unit": "V"}
    assert values["battery_voltage"]["value"] == 53.28
    assert values["battery_current"]["value"] == -7
    assert values["battery_power"]["value"] == -410
    assert values["battery_power"]["raw"] == 0xFE66
    assert values["power_flow"]["raw"] == 0
    assert values["cpu1_firmware_word"]["unit"] is None


@pytest.mark.parametrize(
    ("payload", "outcome", "crc_valid"),
    [
        (b"\x02\x03\x04\x00\x50\x04\x08", "invalid_response", True),
        (b"\x01\x04\x04\x00\x50\x04\x08", "invalid_response", True),
        (b"\x01\x03\x02\x00\x50", "invalid_response", True),
        (b"\x01\x03\x04\x00\x50", "invalid_response", True),
        (b"\x01\x03", "invalid_response", None),
        (b"\x01\x03\x04\x00\x50\x04\x08\x00\x00", "crc_mismatch", False),
        (b"\x01\x03\x04\x00\x51\x04\x08", "ok", True),
        (b"\x01\x03\x04\x00\x50\x02\x04", "ok", True),
    ],
)
async def test_invalid_or_wrong_identity_cannot_start_telemetry(
    cli, payload, outcome, crc_valid
):
    response = frame(cli, payload) if crc_valid is True else payload
    send = AsyncMock(return_value=response)
    result = report()
    await cli.Probe(send, result).collect(3)
    assert send.await_count == 2
    assert not result["identity_verified"]
    assert result["status"] == "identity_unverified"
    assert result["snapshots"] == []
    assert {q["outcome"] for q in result["queries"]} == {outcome}
    assert all(q["crc_valid"] is crc_valid for q in result["queries"])


async def test_split_identity_on_alternate_route(cli):
    send = AsyncMock(
        side_effect=[
            exception(cli),
            reply(cli, 0),
            reply(cli, 0),
            exception(cli),
            reply(cli, 0x50),
            reply(cli, 0x408),
            *[reply(cli, *([0] * count)) for _, count in cli.TELEMETRY],
        ]
    )
    result = report()
    await cli.Probe(send, result).collect(1)
    assert result["verified_route"] == {
        "outer_tunnel_code": 1,
        "outer_collector_address": 255,
        "inner_modbus_unit": 1,
    }
    assert [
        (q["start_register"], q["register_count"]) for q in result["queries"][:6]
    ] == [
        (0xF800, 2),
        (0xF800, 1),
        (0xF801, 1),
    ] * 2
    for index in (0, 3):
        query = result["queries"][index]
        assert query["outcome"] == "modbus_exception"
        assert query["exception_code"] == 2
        assert query["response_function_code"] == 0x83
        assert query["response_hex"] == "01 83 02 c0 f1"
        assert query["crc_valid"] is True
    assert all(q["outer_collector_address"] == 255 for q in result["queries"][6:])


async def test_budget_and_allowlist(cli, monkeypatch):
    blocked = AsyncMock(return_value=exception(cli))
    result = report()
    probe = cli.Probe(blocked, result)
    with pytest.raises(ValueError):
        await probe.read(cli.PRIMARY, 0x1101, 2, snapshot=1)
    with pytest.raises(ValueError):
        await probe.read(cli.PRIMARY, 0x0000, 1)
    with pytest.raises(TypeError):
        await probe.read(cli.PRIMARY, 0xF800, 2, function_code=6)
    blocked.assert_not_called()
    await probe.collect(3)
    assert blocked.await_count == 6
    assert not result["snapshots"]
    with pytest.raises(ValueError):
        await probe.read(cli.PRIMARY, 0xF800, 2)

    monkeypatch.setattr(cli, "SNAPSHOT_INTERVAL", 0)
    valid = AsyncMock(side_effect=lambda *a, **kw: success(cli, *a, **kw))
    probe = cli.Probe(valid, report())
    await probe.collect(3)
    assert valid.await_count == 31
    for register, count in [(0x1101, 4), (0x1105, 1), (0x1101, 2)]:
        with pytest.raises(ValueError):
            await probe.read(cli.PRIMARY, register, count, snapshot=3)
    assert valid.await_count == 31


@pytest.mark.parametrize(
    "scenario", ["callback_timeout", "deadline", "cancelled", "bind_failed", "complete"]
)
async def test_session_consent_deadline_and_cleanup(cli, monkeypatch, scenario):
    request_started = asyncio.Event()
    config = {}
    server = SimpleNamespace(listening_port=8899, start=AsyncMock(), stop=AsyncMock())
    announcer = SimpleNamespace(start=AsyncMock(), stop=AsyncMock())

    async def announce():
        if scenario != "callback_timeout":
            await config["on_ready"](
                SimpleNamespace(
                    reported_device_code=258,
                    product_number="PRIVATE-PN",
                    peer_ip="192.0.2.20",
                )
            )

    async def send(*args, **kwargs):
        request_started.set()
        if scenario in ("deadline", "cancelled"):
            await asyncio.Future()
        return success(cli, *args, **kwargs)

    def make_server(**kwargs):
        config.update(kwargs)
        return server

    server.send_command = AsyncMock(side_effect=send)
    announcer.start.side_effect = announce
    if scenario == "bind_failed":
        server.start.side_effect = OSError("private address 192.0.2.10")
    monkeypatch.setattr(
        cli,
        "_load_local_module",
        {
            "server": SimpleNamespace(CollectorServer=make_server),
            "announcer": SimpleNamespace(CollectorAnnouncer=lambda **kwargs: announcer),
        }.__getitem__,
    )
    monkeypatch.setattr(cli, "DEADLINE", 0.1 if scenario == "deadline" else 1)
    monkeypatch.setattr(cli, "CALLBACK_TIMEOUT", 0.03)
    args = SimpleNamespace(
        confirm_callback=False,
        inverter_address=1,
        snapshots=1,
        listen_ip="192.0.2.10",
        collector_ip="192.0.2.20",
        tcp_port=8899,
    )
    with pytest.raises(ValueError, match="confirm-callback"):
        await cli.run_probe(args, {})
    server.start.assert_not_called()
    args.confirm_callback = True
    result = {}
    if scenario == "cancelled":
        task = asyncio.create_task(cli.run_probe(args, result))
        await asyncio.wait_for(request_started.wait(), 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        await asyncio.wait_for(cli.run_probe(args, result), 2)
    assert result["status"] == {
        "deadline": "deadline_exceeded",
        "bind_failed": "failed",
    }.get(scenario, scenario)
    assert config["request_timeout"] == 2
    server.stop.assert_awaited_once()
    if scenario == "bind_failed":
        announcer.start.assert_not_called()
    else:
        announcer.stop.assert_awaited_once()
    if scenario in ("cancelled", "deadline"):
        assert result["queries"][0]["outcome"] == "cancelled"
    assert result["cleanup"]["listener"] == "stopped"
    assert result["cleanup"]["cloud_recovery"] == "unverified"
    serialized = json.dumps(result)
    assert "192.0.2." not in serialized
    assert "PRIVATE-PN" not in serialized


async def test_per_request_timeout_is_recorded(cli):
    result = report()
    send = AsyncMock(side_effect=TimeoutError)
    await cli.Probe(send, result).collect(1)
    assert send.await_count == 2
    assert [q["outcome"] for q in result["queries"]] == ["timeout", "timeout"]


@pytest.mark.usefixtures("socket_enabled")
async def test_loopback_callback_closes_real_transport(cli, monkeypatch):
    protocol = cli.PROTOCOL
    tasks = []

    async def collector(host, port):
        reader, writer = await asyncio.open_connection(host, port)
        try:
            while header_bytes := await reader.read(1):
                header = protocol.decode_header(
                    header_bytes + await reader.readexactly(7)
                )
                request = await reader.readexactly(header.payload_length)
                response = (
                    b"PRIVATE-COLLECTOR"
                    if header.function_code == protocol.FC_HEARTBEAT
                    else success(cli, request)
                )
                writer.write(
                    protocol.encode_header(
                        header.transaction_id,
                        258,
                        8 + len(response),
                        header.device_address,
                        header.function_code,
                    )
                    + response
                )
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def callback(self):
        tasks.append(asyncio.create_task(collector(self.server_ip, self.server_port)))

    announcer = cli._load_local_module("announcer").CollectorAnnouncer
    monkeypatch.setattr(announcer, "_send_once", callback)
    result = {}
    args = SimpleNamespace(
        confirm_callback=True,
        inverter_address=1,
        snapshots=1,
        listen_ip="127.0.0.1",
        collector_ip="127.0.0.1",
        tcp_port=0,
    )
    try:
        await asyncio.wait_for(cli.run_probe(args, result), 5)
        assert result["status"] == "complete"
        assert result["cleanup"]["listener"] == "stopped"
        await asyncio.wait_for(tasks[0], 1)
        assert "PRIVATE-COLLECTOR" not in json.dumps(result)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
