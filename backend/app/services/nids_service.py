
from threading import Lock, Thread, Event
from typing import Optional

from scapy.all import (
    AsyncSniffer,
    IP,
    TCP,
    UDP,
    resolve_iface,
)

from ml.intrusion_detection.flow_aggregator import FlowAggregator
from ml.intrusion_detection.detection_engine import DetectionEngine


class NIDSService:
    """Live network intrusion detection service."""

    def __init__(
        self,
        interface: Optional[str] = None,
        idle_timeout: int = 60,
        cleanup_interval: int = 5,
    ):
        if idle_timeout <= 0:
            raise ValueError("idle_timeout must be positive")

        if cleanup_interval <= 0:
            raise ValueError("cleanup_interval must be positive")

        self.interface = interface
        self.cleanup_interval = cleanup_interval

        self.flow_aggregator = FlowAggregator(
            idle_timeout=idle_timeout
        )

        self.detection_engine = DetectionEngine()

        self._sniffer = None
        self._lock = Lock()
        self._alerts = []

        self._running = False
        self._cleanup_stop = Event()
        self._cleanup_thread = None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def _store_alerts(self, alerts):
        """Store generated alerts safely."""

        if not alerts:
            return

        with self._lock:
            self._alerts.extend(alerts)

    def process_packet(self, packet):
        """Process one captured IP packet and run packet-level detection."""

        if IP not in packet:
            return

        ip_layer = packet[IP]

        src_port = 0
        dst_port = 0
        tcp_flags = None
        syn_count = 0

        if TCP in packet:
            protocol = 6
            src_port = int(packet[TCP].sport)
            dst_port = int(packet[TCP].dport)
            tcp_flags = int(packet[TCP].flags)

            syn_count = int(
                bool(tcp_flags & 0x02)
                and not bool(tcp_flags & 0x10)
            )

        elif UDP in packet:
            protocol = 17
            src_port = int(packet[UDP].sport)
            dst_port = int(packet[UDP].dport)

        else:
            protocol = int(ip_layer.proto)

        self.flow_aggregator.add_packet(
            src_ip=ip_layer.src,
            dst_ip=ip_layer.dst,
            protocol=protocol,
            packet_size=len(packet),
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
        )

        detection_event = {
            "src_ip": ip_layer.src,
            "dst_ip": ip_layer.dst,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "syn_count": syn_count,
            "packet_count": 1,
        }

        new_alerts = self.detection_engine.analyze_flow(
            detection_event
        )

        self._store_alerts(new_alerts)

    def _process_expired_flows(self, expired_flows):
        """Analyze completed flows without recounting their packets."""

        for flow in expired_flows:
            try:
                new_alerts = self.detection_engine.analyze_completed_flow(
                    flow
                )

                self._store_alerts(new_alerts)

            except (TypeError, ValueError, KeyError) as error:
                print(
                    f"[NIDS] Completed-flow analysis failed: {error}"
                )

    def _cleanup_worker(self):
        """Expire inactive flows and analyze their statistics."""

        while not self._cleanup_stop.wait(
            self.cleanup_interval
        ):
            expired = self.flow_aggregator.expire_idle_flows()

            if expired:
                print(
                    f"[NIDS] Expired {len(expired)} inactive flows"
                )

                self._process_expired_flows(expired)

    def _start_cleanup_worker(self):
        """Start the background flow cleanup thread."""

        if (
            self._cleanup_thread
            and self._cleanup_thread.is_alive()
        ):
            return

        self._cleanup_stop.clear()

        self._cleanup_thread = Thread(
            target=self._cleanup_worker,
            name="NIDS-Flow-Cleanup",
            daemon=True,
        )

        self._cleanup_thread.start()

    def start(self):
        """Start packet capture after successful initialization."""

        with self._lock:
            if self._running:
                return

            if self._sniffer is not None:
                raise RuntimeError(
                    "A previous capture instance has not been cleaned up"
                )

            self._cleanup_stop.clear()

            sniffer = None
            capture_ready = Event()

            try:
                resolved_interface = (
                    resolve_iface(self.interface)
                    if self.interface is not None
                    else None
                )

                sniffer = AsyncSniffer(
                    iface=resolved_interface,
                    filter="ip",
                    prn=self.process_packet,
                    store=False,
                    started_callback=capture_ready.set,
                )

                self._sniffer = sniffer
                sniffer.start()

                if not capture_ready.wait(timeout=5):
                    capture_error = getattr(
                        sniffer, "exception", None
                    )

                    if capture_error:
                        raise RuntimeError(
                            "Packet capture initialization failed"
                        ) from capture_error

                    raise TimeoutError(
                        "Packet capture did not initialize within 5 seconds"
                    )

                capture_error = getattr(
                    sniffer, "exception", None
                )

                if capture_error:
                    raise RuntimeError(
                        "Packet capture initialization failed"
                    ) from capture_error

                if not sniffer.running:
                    raise RuntimeError(
                        "Scapy capture thread is not running"
                    )

                self._running = True
                self._start_cleanup_worker()

            except Exception:
                self._running = False
                self._sniffer = None
                self._cleanup_stop.set()

                if sniffer is not None and sniffer.running:
                    try:
                        sniffer.stop(join=True)
                    except Exception:
                        pass

                raise

    def stop(self):
        """Stop packet capture and background cleanup."""

        self._cleanup_stop.set()

        with self._lock:
            sniffer = self._sniffer
            self._sniffer = None
            self._running = False

        try:
            if sniffer is not None and sniffer.running:
                sniffer.stop(join=True)

        finally:
            cleanup_thread = self._cleanup_thread

            if (
                cleanup_thread is not None
                and cleanup_thread.is_alive()
            ):
                cleanup_thread.join(
                    timeout=self.cleanup_interval + 2
                )

            # Process remaining flows when capture stops.
            remaining_flows = self.flow_aggregator.get_active_flows()
            self.flow_aggregator.clear()

            if remaining_flows:
                print(
                    f"[NIDS] Processing {len(remaining_flows)} remaining flows"
                )
                self._process_expired_flows(remaining_flows)

    def get_active_flows(self) -> list[dict]:
        """Return currently active network flows."""

        return self.flow_aggregator.get_active_flows()

    def get_alerts(self) -> list[dict]:
        """Return stored security alerts."""

        with self._lock:
            return list(self._alerts)

    def clear_alerts(self):
        """Remove stored security alerts."""

        with self._lock:
            self._alerts.clear()
