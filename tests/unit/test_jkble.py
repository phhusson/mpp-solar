"""Tests for JK BMS BLE framing and IO handling."""
import unittest
from collections import deque
from unittest import mock

from mppsolar.inout.jkbleio import JkBleIO
from mppsolar.inout.jkbledelegate import jkBleDelegate
from mppsolar.protocols.jk02_32 import jk02_32
from mppsolar.protocols.jkabstractprotocol import SOR, XSOR


# Complete getInfo frame captured from a JK-BD4A8S4P (software 15.41)
# in fail-mppsolar-jk02_32.pcapng.
INFO_FRAME = bytes.fromhex(
    "55aaeb9003cb4a4b5f42443441385334500000000000313548000000000031352e3431000000e79fa7000700000042313256000000000000000000000000313233340000000000000000000000003236303831320000363034313333313033313000303030004a4b2d424d530000000000000000000031323334353700000000"
    "0000000000004a4b2d424d5300000000000000000000"
    "ffffffff1fe91d0200000000901f00000000c0d8e7f73c00000100000000000000000000ff670000000000000000000000000000ff0f000000000000000000000000000000ff670000000000000000000000000009080001640000005f0000003c000000320000000000000000000000100e00003232011e0000000000000000"
    "000000000000000000fe9f699f0f0000000000000044"
)
ACK_FRAME = bytes.fromhex("aa5590ebc8010100000000000000000000000044")
AT_NOISE = b"AT\r\n"

# Capture notification boundaries from the pcap.
INFO_NOTIFICATIONS = [
    INFO_FRAME[:128],
    INFO_FRAME[128:150],
    INFO_FRAME[150:278],
    INFO_FRAME[278:300],
]


class FakeDescriptor:
    def __init__(self, handle, uuid="2902"):
        self.handle = handle
        self.uuid = uuid
        self.writes = []

    def write(self, value, withResponse=False):
        self.writes.append((bytes(value), withResponse))


class FakeCharacteristic:
    def __init__(self, uuid, handle, properties, descriptors=None, device=None):
        self.uuid = uuid
        self.handle = handle
        self.valHandle = handle
        self.properties = properties
        self.descriptors = descriptors or []
        self.device = device
        self.writes = []
        self.reads = 0

    def getHandle(self):
        return self.valHandle

    def read(self):
        self.reads += 1
        return b"JK-BD4A8S4P"

    def write(self, data, withResponse=False):
        self.writes.append((bytes(data), withResponse))
        if self.device is not None:
            self.device.on_write(self, bytes(data))

    def getDescriptors(self, forUUID=None, hndEnd=0xFFFF):
        if forUUID is None:
            return [d for d in self.descriptors if d.handle <= hndEnd]
        target = self._normalise_uuid(forUUID)
        return [
            d
            for d in self.descriptors
            if d.handle <= hndEnd and self._normalise_uuid(d.uuid) == target
        ]

    @staticmethod
    def _normalise_uuid(uuid):
        if isinstance(uuid, int):
            return f"{uuid:04x}"
        value = str(uuid).lower().replace("-", "")
        suffix = "00001000800000805f9b34fb"
        if len(value) == 32 and value.startswith("0000") and value.endswith(suffix):
            return value[4:8]
        return value


class FakeService:
    def __init__(self, uuid, characteristics, hndEnd=0xFFFF):
        self.uuid = uuid
        self.characteristics = characteristics
        self.hndStart = 1
        self.hndEnd = hndEnd

    def getCharacteristics(self, forUUID=None):
        if forUUID is None:
            return list(self.characteristics)
        target = FakeCharacteristic._normalise_uuid(forUUID)
        return [
            c
            for c in self.characteristics
            if FakeCharacteristic._normalise_uuid(c.uuid) == target
        ]


class FakeDevice:
    def __init__(self, services, on_write=None):
        self.services = services
        self.delegate = None
        self.queue = deque()
        self.on_write = on_write
        self.wait_calls = []

    def withDelegate(self, delegate):
        self.delegate = delegate

    def getServiceByUUID(self, uuid):
        target = FakeCharacteristic._normalise_uuid(uuid)
        for service in self.services:
            if FakeCharacteristic._normalise_uuid(service.uuid) == target:
                return service
        raise RuntimeError(f"Service {uuid} not found")

    def waitForNotifications(self, timeout):
        self.wait_calls.append(timeout)
        if not self.queue:
            return False
        handle, data = self.queue.popleft()
        self.delegate.handleNotification(handle, data)
        return True


class TestJkFrameHelpers(unittest.TestCase):
    def setUp(self):
        self.protocol = jk02_32()

    def test_wipe_to_start_uses_earliest_preamble(self):
        record = bytearray(b"junk" + SOR + b"a" * 10 + XSOR + b"b" * 20)
        result = self.protocol.wipe_to_start(record)
        self.assertTrue(bytes(result).startswith(SOR))
        self.assertEqual(bytes(result), bytes(record[4:]))

    def test_wipe_to_start_discards_noise_only(self):
        result = self.protocol.wipe_to_start(bytearray(AT_NOISE))
        self.assertEqual(len(result), 0)

    def test_frame_length_and_crc_checks(self):
        self.assertEqual(len(INFO_FRAME), 300)
        self.assertTrue(self.protocol.is_record_complete(INFO_FRAME))
        self.assertTrue(self.protocol.is_record_complete(ACK_FRAME))
        self.assertTrue(self.protocol.is_record_ack(ACK_FRAME))

        bad_crc = bytearray(INFO_FRAME)
        bad_crc[-1] ^= 0xFF
        self.assertFalse(self.protocol.is_record_complete(bytes(bad_crc)))

        # A 320 byte buffer is a 300 byte frame plus an ACK, not one frame.
        self.assertFalse(self.protocol.is_record_complete(INFO_FRAME + ACK_FRAME))


class TestJkBleDelegate(unittest.TestCase):
    def setUp(self):
        self.protocol = jk02_32()

    def _delegate(self, record_type, expect_ack=False):
        class Receiver:
            record = None

        receiver = Receiver()
        delegate = jkBleDelegate(receiver, self.protocol, record_type, expect_ack)
        return receiver, delegate

    def test_pcap_get_info_fragments_assemble(self):
        receiver, delegate = self._delegate("3")
        delegate.handleNotification(0x12, AT_NOISE)
        for notification in INFO_NOTIFICATIONS:
            delegate.handleNotification(0x12, notification)
        self.assertEqual(bytes(receiver.record), INFO_FRAME)
        self.assertEqual(len(delegate.notificationData), 0)

    def test_ack_and_at_noise_ignored_for_queries(self):
        receiver, delegate = self._delegate("2", expect_ack=False)
        delegate.handleNotification(0x12, ACK_FRAME + AT_NOISE)
        self.assertIsNone(receiver.record)
        self.assertTrue(delegate.ack_received)
        self.assertEqual(delegate.ack_status, 0x01)
        self.assertEqual(len(delegate.notificationData), 0)

    def test_ack_returned_for_setters(self):
        receiver, delegate = self._delegate("2", expect_ack=True)
        delegate.handleNotification(0x12, ACK_FRAME + AT_NOISE)
        self.assertEqual(bytes(receiver.record), ACK_FRAME)
        self.assertTrue(delegate.ack_received)

    def test_wrong_type_is_ignored_without_losing_following_frame(self):
        protocol = jk02_32()
        cell_frame = protocol.COMMANDS["getCellData"]["test_responses"][0]
        receiver, delegate = self._delegate("3")
        delegate.handleNotification(0x12, cell_frame[:150])
        delegate.handleNotification(0x12, cell_frame[150:])
        self.assertIsNone(receiver.record)
        delegate.handleNotification(0x12, INFO_FRAME)
        self.assertEqual(bytes(receiver.record), INFO_FRAME)

    def test_invalid_frame_resyncs_to_next_frame(self):
        receiver, delegate = self._delegate("3")
        bad_frame = bytearray(INFO_FRAME)
        bad_frame[-1] ^= 0xFF
        delegate.handleNotification(0x12, AT_NOISE + bytes(bad_frame) + AT_NOISE + INFO_FRAME)
        self.assertEqual(bytes(receiver.record), INFO_FRAME)

    def test_full_frame_and_ack_in_same_notification(self):
        receiver, delegate = self._delegate("3")
        delegate.handleNotification(0x12, INFO_FRAME + ACK_FRAME + AT_NOISE)
        self.assertEqual(bytes(receiver.record), INFO_FRAME)
        self.assertTrue(delegate.ack_received)
        self.assertEqual(len(delegate.notificationData), 0)


class TestJkBleIO(unittest.TestCase):
    def setUp(self):
        self.protocol = jk02_32()

    def _make_io(self, service, script=None):
        on_write = None
        device = FakeDevice([service], on_write=None)

        def handle_write(char, data):
            if script is not None:
                script(device, char, data)

        device.on_write = handle_write
        for char in service.characteristics:
            char.device = device
        io = JkBleIO("c8:47:80:7a:65:f2")
        io._device = device
        io._delegate = jkBleDelegate(io, self.protocol, "3", False)
        device.withDelegate(io._delegate)
        return io, device

    @staticmethod
    def _old_layout_service():
        # Old BLE module (C8:47:80 / C8:47:8C): FFE2 is write-only, FFE1 is
        # notify/write and has no CCCD.
        ffe2 = FakeCharacteristic("ffe2", 0x10, 0x04)
        ffe1 = FakeCharacteristic("ffe1", 0x12, 0x1C)
        return FakeService("ffe0", [ffe2, ffe1], hndEnd=0x13)

    @staticmethod
    def _new_layout_service():
        # New BLE module (20:21:11): FFE1 write handle 0x03, FFE1 notify
        # handle 0x05 with CCCD 0x2902 at handle 0x06.
        cccd = FakeDescriptor(0x06)
        write_char = FakeCharacteristic("ffe1", 0x03, 0x0C)
        notify_char = FakeCharacteristic("ffe1", 0x05, 0x12, descriptors=[cccd])
        service = FakeService("ffe0", [write_char, notify_char], hndEnd=0xFFFF)
        return service, write_char, notify_char, cccd

    def test_get_info_from_pcap_notifications(self):
        service = self._old_layout_service()

        def script(device, char, data):
            for notification in INFO_NOTIFICATIONS:
                device.queue.append((0x12, notification))

        io, device = self._make_io(service, script)
        full_command = self.protocol.get_full_command("getInfo")
        result = io.ble_get_data(full_command, command_name="getInfo")

        self.assertEqual(result, INFO_FRAME)
        ffe1 = service.getCharacteristics("ffe1")[0]
        # The passed command is sent, not a second hardcoded getInfo.
        self.assertEqual(ffe1.writes, [(full_command, False)])
        # No bogus writes to handle 0x0b or the characteristic value handle.
        for char in service.characteristics:
            for sent, _ in char.writes:
                self.assertNotEqual(sent, b"\x01\x00")
        # Deadline based wait returns as soon as the complete frame is assembled.
        self.assertTrue(device.wait_calls)
        self.assertTrue(all(0 < timeout <= 2.0 for timeout in device.wait_calls))

    def test_new_layout_uses_dynamic_handles_and_cccd(self):
        service, write_char, notify_char, cccd = self._new_layout_service()

        def script(device, char, data):
            if data == b"\x01\x00":
                return
            if data[4] == 0x97:
                # Prime getInfo: response frame followed by ACK.
                device.queue.append((0x05, AT_NOISE + INFO_FRAME[:150]))
                device.queue.append((0x05, INFO_FRAME[150:] + ACK_FRAME + AT_NOISE))
            elif data[4] == 0x96:
                cell_frame = self.protocol.COMMANDS["getCellData"]["test_responses"][0]
                device.queue.append((0x05, AT_NOISE + cell_frame[:150]))
                device.queue.append((0x05, cell_frame[150:] + ACK_FRAME))

        io, device = self._make_io(service, script)
        # getCellData needs record_type "2" on the delegate.
        io._delegate.reset(record_type="2")
        full_command = self.protocol.get_full_command("getCellData")
        result = io.ble_get_data(full_command, command_name="getCellData")

        cell_frame = self.protocol.COMMANDS["getCellData"]["test_responses"][0]
        self.assertEqual(result, cell_frame)
        self.assertEqual(cccd.writes, [(b"\x01\x00", True)])
        self.assertEqual(write_char.writes, [(self.protocol.get_full_command("getInfo"), False), (full_command, False)])
        self.assertEqual(notify_char.writes, [])

    def test_query_timeout_is_bounded_with_continuous_at_noise(self):
        service = self._old_layout_service()
        self.protocol.get_full_command("getInfo")
        full_command = self.protocol.get_full_command("getInfo")

        def script(device, char, data):
            # Always keep AT notifications available, like firmware 15.41.
            for _ in range(50):
                device.queue.append((0x12, AT_NOISE))

        io, device = self._make_io(service, script)
        with mock.patch("mppsolar.inout.jkbleio.RESPONSE_TIMEOUT", 0.05):
            result = io.ble_get_data(full_command, command_name="getInfo")
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
