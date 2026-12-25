"""Tests for JK BMS continuous BLE streaming and CLI helper."""

from collections import deque
import signal
import tomllib
import unittest
from unittest import mock

from mppsolar.inout.jkbledelegate import jkBleDelegate
from mppsolar.inout.jkbleio import JkBleIO
from mppsolar.jkbms_continuous import build_parser, main, run_continuous
from mppsolar.protocols.jk02_32 import jk02_32
from tests.unit.test_jkble import (
    ACK_FRAME,
    AT_NOISE,
    INFO_FRAME,
    FakeCharacteristic,
    FakeDescriptor,
    FakeService,
)


class StreamingFakeDevice:
    def __init__(self, services, on_write=None, script_errors=None):
        self.services = services
        self.delegate = None
        self.queue = deque()
        self.on_write = on_write
        self.script_errors = script_errors or {}
        self.wait_calls = 0

    def withDelegate(self, delegate):
        self.delegate = delegate

    def getServiceByUUID(self, uuid):
        target = FakeCharacteristic._normalise_uuid(uuid)
        for service in self.services:
            if FakeCharacteristic._normalise_uuid(service.uuid) == target:
                return service
        raise RuntimeError(f"Service {uuid} not found")

    def waitForNotifications(self, timeout):
        self.wait_calls += 1
        if self.wait_calls in self.script_errors:
            raise self.script_errors[self.wait_calls]
        if not self.queue:
            return False
        item = self.queue.popleft()
        if isinstance(item, Exception):
            raise item
        handle, data = item
        self.delegate.handleNotification(handle, data)
        return True


class RecordingOutput:
    def __init__(self):
        self.records = []

    def output(self, *args, **kwargs):
        self.records.append(kwargs["data"])


class TestJkBleStream(unittest.TestCase):
    def setUp(self):
        self.protocol = jk02_32()
        self.cell_frame = self.protocol.COMMANDS["getCellData"]["test_responses"][0]

    def _new_layout_service(self):
        cccd = FakeDescriptor(0x06)
        write_char = FakeCharacteristic("ffe1", 0x03, 0x0C)
        notify_char = FakeCharacteristic("ffe1", 0x05, 0x12, descriptors=[cccd])
        service = FakeService("ffe0", [write_char, notify_char], hndEnd=0xFFFF)
        return service, write_char, notify_char, cccd

    def test_delegate_on_record_delivers_all_frames(self):
        seen = []

        class Receiver:
            record = None

        receiver = Receiver()
        delegate = jkBleDelegate(
            receiver, self.protocol, "2", False, on_record=seen.append
        )
        delegate.handleNotification(
            0x05, AT_NOISE + INFO_FRAME + ACK_FRAME + self.cell_frame + self.cell_frame
        )
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[0], self.cell_frame)
        self.assertEqual(seen[1], self.cell_frame)

    def test_stream_records_keeps_single_connection(self):
        service, write_char, _, cccd = self._new_layout_service()
        device = StreamingFakeDevice([service])

        def handle_write(char, data):
            if data[4] == 0x97:
                device.queue.append((0x05, INFO_FRAME + ACK_FRAME))
            elif data[4] == 0x96:
                device.queue.append((0x05, AT_NOISE + self.cell_frame[:150]))
                device.queue.append((0x05, self.cell_frame[150:] + self.cell_frame))
                device.queue.append((0x05, self.cell_frame))

        device.on_write = handle_write
        for char in service.characteristics:
            char.device = device

        io = JkBleIO("c8:47:80:7a:65:f2")
        connect_calls = 0
        disconnect_calls = 0

        def fake_connect(
            mac=None,
            protocol=None,
            record_type=0x02,
            expect_ack=False,
            on_record=None,
            should_stop=None,
        ):
            nonlocal connect_calls
            connect_calls += 1
            io._device = device
            io._delegate = jkBleDelegate(
                io, protocol, record_type, expect_ack, on_record=on_record
            )
            device.withDelegate(io._delegate)
            return True

        def fake_disconnect():
            nonlocal disconnect_calls
            disconnect_calls += 1
            io._device = None
            io._delegate = None

        io.ble_connect = fake_connect
        io.ble_disconnect = fake_disconnect

        full_command = self.protocol.get_full_command("getCellData")
        received = []
        with mock.patch("mppsolar.inout.jkbleio.SETTLE_TIME", 0):
            for rec in io.stream_records(
                full_command,
                self.protocol,
                command_name="getCellData",
                record_type="2",
                wait_timeout=0.01,
                repoll_timeout=10.0,
                should_stop=lambda: len(received) >= 3,
            ):
                received.append(rec)

        self.assertEqual(len(received), 3)
        self.assertTrue(all(r == self.cell_frame for r in received))
        self.assertEqual(connect_calls, 1)
        self.assertEqual(disconnect_calls, 1)
        self.assertEqual(cccd.writes, [(b"\x01\x00", True)])
        self.assertEqual(
            write_char.writes,
            [(self.protocol.get_full_command("getInfo"), False), (full_command, False)],
        )

    def test_stream_records_repolls_without_disconnect(self):
        service, write_char, _, _ = self._new_layout_service()
        device = StreamingFakeDevice([service])
        get_cell_writes = 0

        def handle_write(char, data):
            nonlocal get_cell_writes
            if data[4] == 0x97:
                device.queue.append((0x05, ACK_FRAME))
            elif data[4] == 0x96:
                get_cell_writes += 1
                device.queue.append((0x05, self.cell_frame))

        device.on_write = handle_write
        for char in service.characteristics:
            char.device = device

        io = JkBleIO("c8:47:80:7a:65:f2")
        connect_calls = 0
        disconnect_calls = 0

        def fake_connect(
            mac=None,
            protocol=None,
            record_type=0x02,
            expect_ack=False,
            on_record=None,
            should_stop=None,
        ):
            nonlocal connect_calls
            connect_calls += 1
            io._device = device
            io._delegate = jkBleDelegate(
                io, protocol, record_type, expect_ack, on_record=on_record
            )
            device.withDelegate(io._delegate)
            return True

        def fake_disconnect():
            nonlocal disconnect_calls
            disconnect_calls += 1

        io.ble_connect = fake_connect
        io.ble_disconnect = fake_disconnect

        full_command = self.protocol.get_full_command("getCellData")
        received = []
        clock = iter([0.0, 0.0, 0.0, 2.0, 2.0, 2.0])
        with (
            mock.patch("mppsolar.inout.jkbleio.SETTLE_TIME", 0),
            mock.patch(
                "mppsolar.inout.jkbleio.time.monotonic",
                side_effect=lambda: next(clock, 10.0),
            ),
        ):
            for rec in io.stream_records(
                full_command,
                self.protocol,
                command_name="getCellData",
                record_type="2",
                wait_timeout=0.01,
                repoll_timeout=1.0,
                should_stop=lambda: len(received) >= 2,
            ):
                received.append(rec)

        self.assertEqual(len(received), 2)
        self.assertEqual(get_cell_writes, 2)
        self.assertEqual(connect_calls, 1)
        self.assertEqual(disconnect_calls, 1)

    def test_stream_records_propagates_disconnect_and_cleans_up(self):
        service, _, _, _ = self._new_layout_service()
        device = StreamingFakeDevice([service])

        def handle_write(char, data):
            if data[4] == 0x97:
                device.queue.append((0x05, ACK_FRAME))
            elif data[4] == 0x96:
                device.queue.append(RuntimeError("BLE disconnected"))

        device.on_write = handle_write
        for char in service.characteristics:
            char.device = device

        io = JkBleIO("c8:47:80:7a:65:f2")
        disconnect_calls = 0

        def fake_connect(
            mac=None,
            protocol=None,
            record_type=0x02,
            expect_ack=False,
            on_record=None,
            should_stop=None,
        ):
            io._device = device
            io._delegate = jkBleDelegate(
                io, protocol, record_type, expect_ack, on_record=on_record
            )
            device.withDelegate(io._delegate)
            return True

        def fake_disconnect():
            nonlocal disconnect_calls
            disconnect_calls += 1

        io.ble_connect = fake_connect
        io.ble_disconnect = fake_disconnect

        full_command = self.protocol.get_full_command("getCellData")
        with mock.patch("mppsolar.inout.jkbleio.SETTLE_TIME", 0):
            with self.assertRaisesRegex(RuntimeError, "BLE disconnected"):
                list(
                    io.stream_records(
                        full_command,
                        self.protocol,
                        command_name="getCellData",
                        record_type="2",
                        wait_timeout=0.01,
                    )
                )

        self.assertEqual(disconnect_calls, 1)

    def test_ble_connect_stops_when_should_stop_set(self):
        attempts = 0
        stop = {"requested": False}

        class FailingPeripheral:
            def __init__(self, _addr):
                pass

            def withDelegate(self, _delegate):
                pass

            def connect(self, _mac):
                nonlocal attempts
                attempts += 1
                stop["requested"] = True
                raise RuntimeError("connect failed")

            def disconnect(self):
                pass

        fake_btle = mock.Mock(Peripheral=FailingPeripheral)
        io = JkBleIO("c8:47:80:7a:65:f2")
        io.maxConnectionAttempts = 3
        with mock.patch("mppsolar.inout.jkbleio.btle", fake_btle):
            connected = io.ble_connect(
                "c8:47:80:7a:65:f2",
                self.protocol,
                "2",
                False,
                should_stop=lambda: stop["requested"],
            )
        self.assertFalse(connected)
        self.assertEqual(attempts, 1)

    def test_stream_records_returns_cleanly_when_connect_stopped(self):
        io = JkBleIO("c8:47:80:7a:65:f2")
        stop = {"requested": False}

        def fake_connect(
            mac=None,
            protocol=None,
            record_type=0x02,
            expect_ack=False,
            on_record=None,
            should_stop=None,
        ):
            stop["requested"] = True
            return False

        io.ble_connect = fake_connect
        full_command = self.protocol.get_full_command("getCellData")
        records = list(
            io.stream_records(
                full_command,
                self.protocol,
                command_name="getCellData",
                record_type="2",
                should_stop=lambda: stop["requested"],
            )
        )
        self.assertEqual(records, [])


class TestRunContinuous(unittest.TestCase):
    def setUp(self):
        self.protocol = jk02_32()
        self.cell_frame = self.protocol.COMMANDS["getCellData"]["test_responses"][0]

    def test_run_continuous_decodes_timestamp_and_count(self):
        class FakeIO:
            def __init__(self, frames):
                self.frames = frames
                self.stream_calls = 0

            def stream_records(self, *args, **kwargs):
                self.stream_calls += 1
                yield from self.frames

        io = FakeIO([self.cell_frame, self.cell_frame, self.cell_frame])
        out = RecordingOutput()
        rc = run_continuous(
            io=io,
            protocol=self.protocol,
            command="getCellData",
            outputs=[out],
            output_kwargs={},
            count=2,
            timestamp=True,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(io.stream_calls, 1)
        self.assertEqual(len(out.records), 2)
        self.assertIn("Timestamp", out.records[0])
        self.assertIn("Voltage_Cell01", out.records[0])

    def test_run_continuous_throttles_by_interval(self):
        class FakeIO:
            def __init__(self, frames):
                self.frames = frames

            def stream_records(self, *args, **kwargs):
                yield from self.frames

        io = FakeIO([self.cell_frame, self.cell_frame, self.cell_frame])
        out = RecordingOutput()
        times = iter([0.0, 2.0, 6.0])
        with mock.patch(
            "mppsolar.jkbms_continuous.time.monotonic", side_effect=lambda: next(times)
        ):
            rc = run_continuous(
                io=io,
                protocol=self.protocol,
                command="getCellData",
                outputs=[out],
                output_kwargs={},
                interval=5.0,
                count=2,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(out.records), 2)

    def test_run_continuous_reconnects_or_exits(self):
        class FlakyIO:
            def __init__(self, frame):
                self.frame = frame
                self.calls = 0

            def stream_records(self, *args, **kwargs):
                self.calls += 1
                if self.calls == 1:
                    raise ConnectionError("lost link")
                yield self.frame

        out = RecordingOutput()
        io = FlakyIO(self.cell_frame)
        rc = run_continuous(
            io=io,
            protocol=self.protocol,
            command="getCellData",
            outputs=[out],
            output_kwargs={},
            reconnect_delay=0.0,
            count=1,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(io.calls, 2)
        self.assertEqual(len(out.records), 1)

        io2 = FlakyIO(self.cell_frame)
        rc2 = run_continuous(
            io=io2,
            protocol=self.protocol,
            command="getCellData",
            outputs=[RecordingOutput()],
            output_kwargs={},
            no_reconnect=True,
        )
        self.assertEqual(rc2, 1)
        self.assertEqual(io2.calls, 1)

    def test_parser_and_script_entrypoint(self):
        args = build_parser().parse_args(["-p", "C8:47:80:7A:65:F2", "-P", "jk02_32"])
        self.assertEqual(args.port, "C8:47:80:7A:65:F2")
        self.assertEqual(args.protocol, "jk02_32")
        self.assertEqual(args.command, "getCellData")
        self.assertEqual(args.output, "json")

        with open("pyproject.toml", "rb") as f:
            data = tomllib.load(f)
        self.assertEqual(
            data["tool"]["poetry"]["scripts"]["jkbms-continuous"],
            "mppsolar.jkbms_continuous:main",
        )

    def test_second_sigint_raises_keyboard_interrupt(self):
        handlers = {}

        def fake_signal(sig, handler):
            handlers[sig] = handler

        def fake_run_continuous(**kwargs):
            should_stop = kwargs["should_stop"]
            self.assertFalse(should_stop())
            handlers[signal.SIGINT](signal.SIGINT, None)
            self.assertTrue(should_stop())
            with self.assertRaises(KeyboardInterrupt):
                handlers[signal.SIGINT](signal.SIGINT, None)
            self.assertIs(handlers[signal.SIGINT], signal.SIG_DFL)
            return 0

        with (
            mock.patch(
                "mppsolar.jkbms_continuous.signal.signal", side_effect=fake_signal
            ),
            mock.patch(
                "mppsolar.jkbms_continuous.run_continuous",
                side_effect=fake_run_continuous,
            ),
            mock.patch("mppsolar.jkbms_continuous.mqtt_manager"),
        ):
            rc = main(["-p", "C8:47:80:7A:65:F2", "-P", "jk02_32"])

        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
