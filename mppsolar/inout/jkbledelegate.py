import logging

try:
    from bluepy import btle

    _DefaultDelegate = btle.DefaultDelegate
except ImportError:
    btle = None

    class _DefaultDelegate:
        pass


log = logging.getLogger("jkBleDelegate")


class jkBleDelegate(_DefaultDelegate):
    """
    BLE delegate to deal with notifications (information) from the JKBMS device
    """

    def __init__(self, jkbleio, protocol, record_type=None, expect_ack=False, on_record=None):
        super().__init__()
        # extra initialisation here
        self._jkbleio = jkbleio
        if protocol is None:
            print("ERROR")
            exit(1)
        self._protocol = protocol
        self._record_type = record_type
        self._expect_ack = expect_ack
        self._on_record = on_record
        self.notificationData = bytearray()
        self.ack_received = False
        self.ack_status = None

    def reset(self, record_type=None, expect_ack=None):
        """Clear buffered notification data and acknowledgement state."""
        self.notificationData = bytearray()
        self.ack_received = False
        self.ack_status = None
        if record_type is not None:
            self._record_type = record_type
        if expect_ack is not None:
            self._expect_ack = expect_ack

    def handleNotification(self, handle, data):
        # handle is the handle of the characteristic / descriptor that posted the notification
        # data is the data in this notification - may take multiple notifications to get all of a message
        log.debug("From handle: {:#04x} Got {} bytes of data".format(handle, len(data)))
        if not data:
            return
        self.notificationData += bytearray(data)
        self._process_notifications()

    def _process_notifications(self):
        while self.notificationData:
            trimmed = self._protocol.wipe_to_start(self.notificationData)
            if not trimmed:
                log.debug(
                    "No record start in %s - discarding",
                    bytes(self.notificationData).hex(),
                )
                self.notificationData = bytearray()
                return

            if len(trimmed) != len(self.notificationData):
                dropped = len(self.notificationData) - len(trimmed)
                log.debug("Discarding %d bytes before record start", dropped)
                self.notificationData = bytearray(trimmed)

            expected_length = self._protocol.get_record_length(self.notificationData)
            if expected_length is None:
                del self.notificationData[0]
                continue

            # A response/ack may be fragmented across multiple notifications. Keep the
            # partial frame and wait for the rest of the bytes.
            if len(self.notificationData) < expected_length:
                log.debug(
                    "Partial frame: have %d of %d bytes",
                    len(self.notificationData),
                    expected_length,
                )
                return

            candidate = bytes(self.notificationData[:expected_length])
            if not self._protocol.is_record_complete(candidate):
                log.warning(
                    "Invalid record (CRC/length) starting %s - resyncing",
                    candidate[:8].hex(),
                )
                # Drop only one byte so any following valid preamble is found.
                del self.notificationData[0]
                continue

            del self.notificationData[:expected_length]
            self._handle_record(candidate)

    def _handle_record(self, record):
        if self._protocol.is_record_ack(record):
            # Valid ACK frame (0xC8), sent for every processed command.
            self.ack_received = True
            self.ack_status = record[6] if len(record) > 6 else None
            if self._expect_ack:
                self._jkbleio.record = bytearray(record)
                if self._on_record is not None:
                    self._on_record(bytes(record))
                log.debug("ACK record complete")
            else:
                log.debug("Ignoring ACK for query command")
            return

        if not self._protocol.is_record_correct_type(record, self._record_type):
            record_type = record[4] if len(record) > 4 else None
            log.debug(
                "Not expected type of record (expected %s, got %s) - ignoring",
                self._record_type,
                record_type,
            )
            return

        self._jkbleio.record = bytearray(record)
        if self._on_record is not None:
            self._on_record(bytes(record))
        log.debug("record complete")
