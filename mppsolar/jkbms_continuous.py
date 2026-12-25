"""Continuous BLE logger for JK BMS devices."""

from argparse import ArgumentParser
from datetime import datetime, timezone
import logging
from platform import python_version
import signal
import sys
import time

from mppsolar.inout.jkbleio import JkBleIO
from mppsolar.libs.mqtt_manager import mqtt_manager
from mppsolar.libs.mqttbroker_legacy import MqttBroker
from mppsolar.outputs import get_outputs, list_outputs
from mppsolar.protocols import get_protocol, list_protocols
from mppsolar.version import __version__

log = logging.getLogger("jkbms-continuous")
FORMAT = "%(asctime)-15s:%(levelname)s:%(module)s:%(funcName)s@%(lineno)d: %(message)s"


def build_parser():
    description = f"JK BMS Continuous BLE Logger, version: {__version__}, python version: {python_version()}"
    parser = ArgumentParser(description=description)
    parser.add_argument(
        "-n",
        "--name",
        help="Specifies the device name - used to differentiate different devices",
        default="unnamed",
    )
    parser.add_argument(
        "-p",
        "--port",
        help="BLE MAC address of the JK BMS (e.g. C8:47:80:7A:65:F2)",
        default=None,
    )
    parser.add_argument(
        "--dev",
        help="Device identifier for prometheus output labeling (default: None)",
        default=None,
    )
    parser.add_argument(
        "-P",
        "--protocol",
        nargs="?",
        const="help",
        help="Specifies the JK BMS protocol (default: JK04; leave blank to list)",
        default="JK04",
    )
    parser.add_argument(
        "-c",
        "--command",
        nargs="?",
        const="help",
        help="Command to stream (default: getCellData; leave blank to list)",
        default="getCellData",
    )
    parser.add_argument(
        "-T",
        "--tag",
        help="Override the command name used by mqtt/influx outputs",
        default=None,
    )
    parser.add_argument(
        "-o",
        "--output",
        nargs="?",
        const="help",
        help="Output processor(s), comma separated (default: json; leave blank to list)",
        default="json",
    )
    parser.add_argument(
        "--keepcase",
        action="store_true",
        help="Do not convert field names to lowercase",
    )
    parser.add_argument(
        "--filter",
        help="Only output fields matching this regex (uses re.search)",
        default=None,
    )
    parser.add_argument(
        "--exclfilter",
        help="Exclude fields matching this regex (uses re.search)",
        default=None,
    )
    parser.add_argument(
        "--timestamp",
        action="store_true",
        help="Add an ISO-8601 UTC timestamp field to each logged record",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=0.0,
        help="Minimum seconds between logged records; 0 logs every received frame (default: 0)",
    )
    parser.add_argument(
        "--wait-timeout",
        type=float,
        default=1.0,
        help="BLE notification wait timeout in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--repoll-timeout",
        type=float,
        default=5.0,
        help="Re-send command on the open BLE connection after this many seconds without data; 0 disables (default: 5.0)",
    )
    parser.add_argument(
        "--reconnect-delay",
        type=float,
        default=5.0,
        help="Seconds to wait before reconnecting after a dropped BLE connection (default: 5.0)",
    )
    parser.add_argument(
        "--no-reconnect",
        action="store_true",
        help="Exit with an error instead of reconnecting if the BLE connection drops",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Stop after logging this many records; 0 runs continuously (default: 0)",
    )
    parser.add_argument(
        "-q",
        "--mqttbroker",
        help="MQTT broker hostname/IP (default: localhost)",
        default="localhost",
    )
    parser.add_argument(
        "--mqttport",
        type=int,
        help="MQTT broker port (default: 1883)",
        default=1883,
    )
    parser.add_argument(
        "--mqtttopic",
        help="Override topic (or prefix) for mqtt messages (default: None)",
        default=None,
    )
    parser.add_argument(
        "--mqttuser",
        help="Username for authenticated mqtt broker publishing",
        default=None,
    )
    parser.add_argument(
        "--mqttpass",
        help="Password for authenticated mqtt broker publishing",
        default=None,
    )
    parser.add_argument(
        "--udpport",
        type=int,
        help="UDP port (default: 5555)",
        default=5555,
    )
    parser.add_argument(
        "--postgres_url",
        help="PostgresSQL connection url",
        default=None,
    )
    parser.add_argument(
        "--mongo_url",
        help="Mongo connection url",
        default=None,
    )
    parser.add_argument(
        "--mongo_db",
        help="Mongo db name (default: mppsolar)",
        default="mppsolar",
    )
    parser.add_argument(
        "--pushurl",
        help="PushGateway URL for Prometheus (default: http://localhost:9091/metrics/job/pushgateway)",
        default="http://localhost:9091/metrics/job/pushgateway",
    )
    parser.add_argument(
        "--prom_output_dir",
        help="Output directory for Prometheus .prom files (default: /var/lib/node_exporter)",
        default="/var/lib/node_exporter",
    )
    parser.add_argument(
        "-v", "--version", action="store_true", help="Display the version"
    )
    parser.add_argument(
        "-I", "--info", action="store_true", help="Enable Info and above level messages"
    )
    parser.add_argument(
        "-D",
        "--debug",
        action="store_true",
        help="Enable Debug and above level messages",
    )
    return parser


def _sleep_interruptible(seconds, should_stop):
    deadline = time.monotonic() + max(0.0, seconds)
    while not should_stop():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(remaining, 0.25))


def _emit_record(outputs, decoded, output_kwargs):
    for op in outputs:
        op.output(data=decoded.copy(), **output_kwargs)
    sys.stdout.flush()


def run_continuous(
    io,
    protocol,
    command,
    outputs,
    output_kwargs,
    interval=0.0,
    wait_timeout=1.0,
    repoll_timeout=5.0,
    reconnect_delay=5.0,
    no_reconnect=False,
    count=0,
    timestamp=False,
    should_stop=None,
):
    """Stream frames continuously from a single BLE session and pass decoded dicts to outputs."""
    if should_stop is None:
        stop_check = lambda: False
    else:
        stop_check = should_stop

    command_defn = protocol.get_command_defn(command)
    full_command = protocol.get_full_command(command)
    if command_defn is None or full_command is None:
        log.error(
            "Command '%s' is not defined for protocol '%s'",
            command,
            protocol._protocol_id,
        )
        return 1

    record_type = command_defn.get("record_type")
    expect_ack = bool(
        command_defn.get("type") in ["SETTER", "BLE_SETTER"]
        or command_defn.get("response_type") == "BLE_SETTER"
    )

    emitted = 0
    last_emit_time = None

    while not stop_check():
        try:
            for raw_record in io.stream_records(
                full_command,
                protocol,
                command_name=command,
                record_type=record_type,
                expect_ack=expect_ack,
                wait_timeout=wait_timeout,
                repoll_timeout=repoll_timeout,
                should_stop=stop_check,
            ):
                if stop_check():
                    break

                now = time.monotonic()
                if (
                    interval > 0
                    and last_emit_time is not None
                    and (now - last_emit_time) < interval
                ):
                    continue

                # Ensure jkAbstractProtocol.get_responses() sees the active command definition.
                protocol._command_defn = command_defn
                decoded = protocol.decode(raw_record, command)
                if timestamp:
                    decoded["Timestamp"] = [datetime.now(timezone.utc).isoformat(), ""]

                _emit_record(outputs, decoded, output_kwargs)
                last_emit_time = now
                emitted += 1

                if count > 0 and emitted >= count:
                    return 0

            if stop_check():
                return 0

        except KeyboardInterrupt:
            log.info("Interrupted by user, exiting")
            return 0
        except Exception as e:
            if stop_check():
                return 0
            log.warning("BLE stream error: %s", e)
            if no_reconnect:
                return 1
            log.info("Reconnecting in %.1fs...", reconnect_delay)
            _sleep_interruptible(reconnect_delay, stop_check)

    return 0


def main(argv=None):
    logging.basicConfig(format=FORMAT)
    parser = build_parser()
    args = parser.parse_args(argv)

    root_log = logging.getLogger("")
    if args.debug:
        root_log.setLevel(logging.DEBUG)
    elif args.info:
        root_log.setLevel(logging.INFO)
    else:
        root_log.setLevel(logging.WARNING)

    if args.version:
        print(parser.description)
        return 0

    if args.protocol == "help":
        op = get_outputs("screen")[0]
        op.output(data=list_protocols())
        return 0

    if args.output == "help":
        op = get_outputs("screen")[0]
        op.output(data=list_outputs())
        return 0

    protocol = get_protocol(args.protocol)
    if protocol is None:
        log.error("Unknown protocol: %s", args.protocol)
        return 1

    if args.command == "help":
        op = get_outputs("screen")[0]
        op.output(data=protocol.list_commands(), keep_case=True)
        return 0

    if not args.port:
        parser.error("-p/--port is required")

    outputs = get_outputs(args.output)
    if not outputs:
        log.error("No valid output processors found for '%s'", args.output)
        return 1

    stop = {"requested": False}

    def _handle_stop(signum, _frame):
        if stop["requested"]:
            signal.signal(signum, signal.SIG_DFL)
            raise KeyboardInterrupt
        stop["requested"] = True

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    mqtt_broker = MqttBroker(
        config={
            "name": args.mqttbroker,
            "port": args.mqttport,
            "user": args.mqttuser,
            "pass": args.mqttpass,
        }
    )
    mqtt_broker.set(
        "results_topic",
        args.mqtttopic if args.mqtttopic is not None else "jkbms-continuous",
    )
    mqtt_broker.default_qos = 0

    output_kwargs = {
        "tag": args.tag if args.tag is not None else args.command,
        "name": args.name,
        "mqtt_broker": mqtt_broker,
        "udp_port": args.udpport,
        "postgres_url": args.postgres_url,
        "mongo_url": args.mongo_url,
        "mongo_db": args.mongo_db,
        "push_url": args.pushurl,
        "prom_output_dir": args.prom_output_dir,
        "mqtt_topic": args.mqtttopic,
        "filter": args.filter,
        "excl_filter": args.exclfilter,
        "keep_case": args.keepcase,
        "dev": args.dev,
    }

    io = JkBleIO(device_path=args.port)

    mqtt_manager.start_all()
    try:
        return run_continuous(
            io=io,
            protocol=protocol,
            command=args.command,
            outputs=outputs,
            output_kwargs=output_kwargs,
            interval=args.interval,
            wait_timeout=args.wait_timeout,
            repoll_timeout=args.repoll_timeout,
            reconnect_delay=args.reconnect_delay,
            no_reconnect=args.no_reconnect,
            count=args.count,
            timestamp=args.timestamp,
            should_stop=lambda: stop["requested"],
        )
    finally:
        mqtt_manager.stop_all()


if __name__ == "__main__":
    sys.exit(main())
