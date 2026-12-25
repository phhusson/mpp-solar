"""mppsolar / inout / jkbleio.py"""

from collections import deque
import logging
import time

try:
    from bluepy import btle
except ImportError:
    btle = None
    print("You are missing dependencies in order to be able to use that output.")
    print("To install them, use that command:")
    print("    python -m pip install 'mppsolar[ble]'")

from .baseio import BaseIO
from ..helpers import get_kwargs
from .jkbledelegate import jkBleDelegate

log = logging.getLogger("JkBleIO")

getInfo = (
    b"\xaa\x55\x90\xeb\x97\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x11"
)
# getInfo = b"\xaa\x55\x90\xeb\x97\x00\xdf\x52\x88\x67\x9d\x0a\x09\x6b\x9a\xf6\x70\x9a\x17\xfd"
GET_INFO_COMMAND = getInfo

# GATT characteristic property bits
PROP_WRITE_NO_RESP = 0x04
PROP_WRITE = 0x08
PROP_NOTIFY = 0x10
PROP_INDICATE = 0x20

# Timeouts / delays for BLE command handling (seconds)
RESPONSE_TIMEOUT = 2.0
ACK_TIMEOUT = 1.0
SETTLE_TIME = 0.1


class JkBleIO(BaseIO):
    def __init__(self, device_path) -> None:
        self._device = None
        self._delegate = None
        self._device_path = device_path
        self.maxConnectionAttempts = 3
        self.record = None

    def send_and_receive(self, *args, **kwargs) -> dict:
        # Send the full command via the communications port
        command = get_kwargs(kwargs, "command")
        protocol = get_kwargs(kwargs, "protocol")
        full_command = get_kwargs(kwargs, "full_command")
        if full_command is None:
            full_command = protocol.get_full_command(command)
        log.info(f"full command {full_command} for command {command}")

        command_defn = get_kwargs(kwargs, "command_defn")
        if command_defn is None:
            command_defn = protocol.get_command_defn(command)
        record_type = command_defn.get("record_type") if command_defn else None
        expect_ack = bool(
            command_defn
            and (
                command_defn.get("type") in ["SETTER", "BLE_SETTER"]
                or command_defn.get("response_type") == "BLE_SETTER"
            )
        )
        log.debug(
            f"expected record type {record_type} for command {command} (expect_ack={expect_ack})"
        )

        # Connect to BLE device
        if self.ble_connect(self._device_path, protocol, record_type, expect_ack):
            try:
                response = self.ble_get_data(
                    full_command,
                    command_name=command,
                    expect_ack=expect_ack,
                )
            finally:
                self.ble_disconnect()
        else:
            log.error(f"Failed to connect to {self._device_path}")
            response = None
        # End of BLE device connection
        log.debug(f"Raw response {response}")
        return response

    def ble_connect(
        self,
        mac=None,
        protocol=None,
        record_type=0x02,
        expect_ack=False,
        on_record=None,
        should_stop=None,
    ):
        """
        Connect to a BLE device with 'mac' address
        """
        self._device = None
        self._delegate = None
        # Intialise BLE device
        delegate = jkBleDelegate(
            self, protocol, record_type, expect_ack, on_record=on_record
        )
        self._device = btle.Peripheral(None)
        self._device.withDelegate(delegate)
        # Connect to BLE Device
        connected = False
        attempts = 0
        log.info(f"Attempting to connect to {mac}")
        while not connected:
            if should_stop is not None and should_stop():
                log.info("Stopping BLE connection attempts due to shutdown request")
                return False
            attempts += 1
            if attempts > self.maxConnectionAttempts:
                log.warning(
                    f"Cannot connect to mac {mac} - exceeded {attempts - 1} attempts"
                )
                return connected
            try:
                self._device.connect(mac)
            except Exception as e:
                log.warning(f"BLE connection attempt {attempts} to {mac} failed: {e}")
                try:
                    self._device.disconnect()
                except Exception:
                    pass
                continue
            # MTU negotiation is an optimisation; do not reconnect the device if
            # the BLE module rejects it.
            try:
                self._device.setMTU(330)
            except Exception as e:
                log.warning(
                    f"Unable to set BLE MTU to 330 (continuing with default): {e}"
                )
            self._delegate = delegate
            connected = True
        return connected

    def ble_disconnect(self):
        log.info("Disconnecting BLE Device...")
        if self._device is not None:
            try:
                self._device.disconnect()
            except Exception as e:
                log.debug(f"Error while disconnecting BLE device: {e}")
        self._device = None
        self._delegate = None
        return

    @staticmethod
    def _uuid_short(uuid):
        value = str(uuid).lower().replace("-", "")
        suffix = "00001000800000805f9b34fb"
        if len(value) == 32 and value.startswith("0000") and value.endswith(suffix):
            return value[4:8]
        if len(value) <= 8:
            return value
        return value

    def _select_characteristics(self, service):
        chars = service.getCharacteristics()
        if not chars:
            raise RuntimeError("No characteristics found in JK BMS BLE service")

        uuid_priority = {"ffe1": 0, "ffe2": 1, "ffe3": 2}

        write_candidates = [
            ch
            for ch in chars
            if getattr(ch, "properties", 0) & (PROP_WRITE | PROP_WRITE_NO_RESP)
        ]
        notify_candidates = [
            ch
            for ch in chars
            if getattr(ch, "properties", 0) & (PROP_NOTIFY | PROP_INDICATE)
        ]
        if not write_candidates:
            raise RuntimeError("No writable characteristic found in JK BMS BLE service")
        if not notify_candidates:
            raise RuntimeError("No notify characteristic found in JK BMS BLE service")

        def write_key(ch):
            props = getattr(ch, "properties", 0)
            uuid = self._uuid_short(ch.uuid)
            # Prefer FFE1, then a characteristic supporting write without response.
            return (
                uuid_priority.get(uuid, 3),
                0 if props & PROP_WRITE_NO_RESP else 1,
                ch.getHandle(),
            )

        def notify_key(ch):
            props = getattr(ch, "properties", 0)
            uuid = self._uuid_short(ch.uuid)
            return (
                uuid_priority.get(uuid, 3),
                0 if props & PROP_NOTIFY else 1,
                ch.getHandle(),
            )

        write_char = sorted(write_candidates, key=write_key)[0]
        notify_char = sorted(notify_candidates, key=notify_key)[0]
        return write_char, notify_char, chars

    def _enable_notifications(self, notify_char, service, chars):
        notify_handle = notify_char.getHandle()
        props = getattr(notify_char, "properties", 0)

        # Restrict descriptor discovery to the range up to the next characteristic
        # (or end of service) so we do not pick up CCCDs from other services.
        hnd_end = getattr(service, "hndEnd", 0xFFFF)
        for ch in chars:
            decl_handle = getattr(ch, "handle", None)
            if decl_handle is not None and decl_handle > notify_handle:
                hnd_end = min(hnd_end, decl_handle)

        descriptors = []
        try:
            descriptors = notify_char.getDescriptors(forUUID=0x2902, hndEnd=hnd_end)
        except TypeError:
            try:
                descriptors = notify_char.getDescriptors(forUUID=0x2902)
            except Exception as e:
                log.warning(f"Unable to discover notification CCCD: {e}")
        except Exception as e:
            log.warning(f"Unable to discover notification CCCD: {e}")

        if not descriptors:
            # Older BLE modules (e.g. C8:47:8C...) have no CCCD and send
            # notifications without enabling them explicitly.
            log.debug(
                "No CCCD descriptor for notify characteristic handle 0x%02x",
                notify_handle,
            )
            return

        cccd_value = b"\x01\x00" if props & PROP_NOTIFY else b"\x02\x00"
        for descriptor in descriptors:
            desc_handle = getattr(descriptor, "handle", None)
            try:
                try:
                    descriptor.write(cccd_value, withResponse=True)
                except TypeError:
                    descriptor.write(cccd_value)
                log.info(
                    "Enabled notifications on handle 0x%02x via CCCD 0x%02x",
                    notify_handle,
                    desc_handle if desc_handle is not None else 0,
                )
            except Exception as e:
                log.warning(f"Failed to write CCCD with response: {e}")
                try:
                    try:
                        descriptor.write(cccd_value, withResponse=False)
                    except TypeError:
                        descriptor.write(cccd_value)
                    log.info(
                        "Enabled notifications on handle 0x%02x via CCCD 0x%02x (no response)",
                        notify_handle,
                        desc_handle if desc_handle is not None else 0,
                    )
                except Exception as e2:
                    log.warning(f"Failed to enable notifications via CCCD: {e2}")

    def _write_command(self, command, write_char):
        props = getattr(write_char, "properties", 0)
        with_response = not bool(props & PROP_WRITE_NO_RESP) and bool(
            props & PROP_WRITE
        )
        log.debug(
            "Writing %d bytes to handle 0x%02x (withResponse=%s): %s",
            len(command),
            write_char.getHandle(),
            with_response,
            bytes(command).hex(),
        )
        try:
            result = write_char.write(command, withResponse=with_response)
        except TypeError:
            result = write_char.write(command)
        log.debug(f"Write result: {result}")

    def _wait_for(self, condition, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if condition():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            try:
                self._device.waitForNotifications(remaining)
            except Exception as e:
                log.warning(f"BLE notification wait failed: {e}")
                return False

    def _wait_for_record(self, timeout):
        return self._wait_for(lambda: self.record is not None, timeout)

    def _prime_device_info(self, write_char):
        """Send getInfo first so the BMS starts its response streams."""
        self._delegate.reset()
        self._write_command(GET_INFO_COMMAND, write_char)
        acked = self._wait_for(lambda: self._delegate.ack_received, ACK_TIMEOUT)
        if acked:
            log.debug(
                "Priming getInfo acknowledged (status=%s)", self._delegate.ack_status
            )
        else:
            log.warning("Priming getInfo was not acknowledged; continuing anyway")
        return acked

    @staticmethod
    def _infer_command_name(command, command_name=None):
        if (
            command_name is None
            and isinstance(command, (bytes, bytearray))
            and len(command) > 4
        ):
            if command[4] == 0x97:
                return "getInfo"
            if command[4] == 0x96:
                return "getCellData"
        return command_name

    def _prepare_characteristics(self):
        # Get the device name (best effort)
        try:
            assigned_numbers = getattr(btle, "AssignedNumbers", None)
            generic_access = getattr(assigned_numbers, "genericAccess", "1800")
            device_name_uuid = getattr(assigned_numbers, "deviceName", "2a00")
            serviceId = self._device.getServiceByUUID(generic_access)
            deviceName = serviceId.getCharacteristics(device_name_uuid)[0]
            log.info("Connected to {}".format(deviceName.read()))
        except Exception as e:
            log.warning(f"Error getting device name: {e}")

        # Connect to the notify service
        serviceNotifyUuid = "ffe0"
        serviceNotify = self._device.getServiceByUUID(serviceNotifyUuid)
        write_char, notify_char, chars = self._select_characteristics(serviceNotify)
        log.info(
            "Write characteristic: %s, handle 0x%02x",
            write_char,
            write_char.getHandle(),
        )
        log.info(
            "Notify characteristic: %s, handle 0x%02x",
            notify_char,
            notify_char.getHandle(),
        )

        self._enable_notifications(notify_char, serviceNotify, chars)
        return write_char, notify_char, chars

    def ble_get_data(self, command=None, command_name=None, expect_ack=False):
        self.record = None

        log.debug(f"Command: {command} ({command_name})")

        if command is None:
            return self.record

        command_name = self._infer_command_name(command, command_name)
        write_char, _, _ = self._prepare_characteristics()

        # Reset any notifications received during service discovery.
        self.record = None
        self._delegate.reset()

        if command_name == "getInfo":
            self._write_command(command, write_char)
            if self._wait_for_record(RESPONSE_TIMEOUT):
                log.debug(f"Record now {self.record} len {len(self.record)}")
                return self.record[:300]
            log.warning("Timed out waiting for getInfo response")
            return None

        if command_name == "getCellData":
            # A getInfo request is needed on some BLE modules before cell data
            # starts streaming. Wait for its ACK so the next command is not dropped
            # while the device is still processing the first one.
            self._prime_device_info(write_char)
            self.record = None
            self._delegate.reset()
            time.sleep(SETTLE_TIME)

        self._write_command(command, write_char)
        timeout = ACK_TIMEOUT if expect_ack else RESPONSE_TIMEOUT
        if self._wait_for_record(timeout):
            log.debug(f"Record now {self.record} len {len(self.record)}")
            return self.record[:300]

        log.warning(
            "Timed out waiting for response to command %s (expected ack=%s)",
            command_name,
            expect_ack,
        )
        return None

    def stream_records(
        self,
        command,
        protocol,
        command_name=None,
        record_type=None,
        expect_ack=False,
        wait_timeout=1.0,
        repoll_timeout=5.0,
        should_stop=None,
    ):
        """
        Connect once to the BLE device and yield complete frames continuously
        without disconnecting/reconnecting between readings.
        """
        command_name = self._infer_command_name(command, command_name)
        records = deque()

        if not self.ble_connect(
            self._device_path,
            protocol,
            record_type,
            expect_ack,
            on_record=records.append,
            should_stop=should_stop,
        ):
            if should_stop is not None and should_stop():
                return
            raise ConnectionError(f"Failed to connect to {self._device_path}")

        try:
            write_char, _, _ = self._prepare_characteristics()

            # Reset any notifications received during service discovery.
            self.record = None
            self._delegate.reset()
            records.clear()

            if command_name == "getCellData":
                self._prime_device_info(write_char)
                self.record = None
                self._delegate.reset()
                records.clear()
                time.sleep(SETTLE_TIME)

            self._write_command(command, write_char)
            last_record_time = time.monotonic()

            while should_stop is None or not should_stop():
                # Let BLE disconnect/transport exceptions propagate so the caller can reconnect.
                self._device.waitForNotifications(wait_timeout)

                while records:
                    if should_stop is not None and should_stop():
                        break
                    last_record_time = time.monotonic()
                    yield records.popleft()[:300]

                if should_stop is not None and should_stop():
                    break

                if (
                    repoll_timeout is not None
                    and repoll_timeout > 0
                    and (time.monotonic() - last_record_time) >= repoll_timeout
                ):
                    log.debug(
                        "No record received for %.1fs; re-sending %s on open connection",
                        repoll_timeout,
                        command_name,
                    )
                    self._write_command(command, write_char)
                    last_record_time = time.monotonic()
        finally:
            self.ble_disconnect()
