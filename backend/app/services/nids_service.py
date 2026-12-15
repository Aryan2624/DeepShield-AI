
import logging
from datetime import datetime, timezone
from threading import Event, Lock, Thread
from typing import Optional

from scapy.all import AsyncSniffer, IP, TCP, UDP, resolve_iface

from ml.intrusion_detection.flow_aggregator import FlowAggregator
from ml.intrusion_detection.detection_engine import DetectionEngine
from ml.intrusion_detection.supervised_detector_v6 import (
    SupervisedIntrusionDetectorV6,
)

from app.services.risk_integration import record_detection


logger = logging.getLogger("deepshield.nids")


class NIDSService:
    """Live NIDS with rule-based and optional V6 ML detection."""

    def __init__(
        self,
        interface: Optional[str] = None,
        idle_timeout: int = 60,
        cleanup_interval: int = 5,
        max_alerts: int = 10000,
        enable_ml_detection: bool = False,
        ml_min_confidence: float = 0.80,
    ):
        if idle_timeout <= 0:
            raise ValueError("idle_timeout must be positive")
        if cleanup_interval <= 0:
            raise ValueError("cleanup_interval must be positive")
        if max_alerts <= 0:
            raise ValueError("max_alerts must be positive")
        if not 0.0 <= ml_min_confidence <= 1.0:
            raise ValueError("ml_min_confidence must be between 0 and 1")

        self.interface = interface
        self.cleanup_interval = cleanup_interval
        self.max_alerts = max_alerts

        self.flow_aggregator = FlowAggregator(
            idle_timeout=idle_timeout
        )
        self.detection_engine = DetectionEngine()

        self.enable_ml_detection = enable_ml_detection
        self.ml_min_confidence = ml_min_confidence

        self.ml_detector = None

        if self.enable_ml_detection:
            detector = SupervisedIntrusionDetectorV6()
            detector.load_model()
            self.ml_detector = detector
            logger.warning(
                "Experimental V6 live detection enabled. "
                "Independent-day validation is still required."
            )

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
        """Store NIDS alerts and submit them to the unified risk engine."""
        if not alerts:
            return

        with self._lock:
            self._alerts.extend(alerts)

            if len(self._alerts) > self.max_alerts:
                self._alerts = self._alerts[-self.max_alerts:]

        # Database failures must never interrupt packet capture.
        for alert in alerts:
            try:
                record_detection(
                    source="nids",
                    result=alert,
                )
            except Exception:
                logger.exception(
                    "Failed to submit NIDS alert to Unified Risk Engine"
                )

    def process_packet(self, packet):
        """Process a captured IP packet safely."""
        try:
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

            event = {
                "src_ip": ip_layer.src,
                "dst_ip": ip_layer.dst,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "syn_count": syn_count,
                "packet_count": 1,
            }

            self._store_alerts(
                self.detection_engine.analyze_flow(event)
            )

        except Exception:
            logger.exception("Failed to process captured packet")

    def _analyze_ml_flow(self, flow):
        """Run V6 prediction on a completed flow."""
        if self.ml_detector is None:
            return

        try:
            result = self.ml_detector.predict_flow(flow)

            prediction = result["prediction"]
            confidence = result["confidence"]

            if prediction.upper() == "BENIGN":
                return

            if confidence < self.ml_min_confidence:
                return

            alert = {
                "alert_type": "ML_INTRUSION_DETECTED",
                "source": "supervised_v6",
                "severity": "HIGH",
                "category": prediction,
                "message": (
                    f"V6 classified network flow as {prediction}"
                ),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "src_ip": flow.get("src_ip"),
                "dst_ip": flow.get("dst_ip"),
                "src_port": flow.get("src_port"),
                "dst_port": flow.get("dst_port"),
                "protocol": flow.get("protocol"),
                "confidence": round(confidence, 4),
                "is_attack": True,
                "experimental": True,
            }

            self._store_alerts([alert])

            logger.info(
                "V6 prediction: %s (confidence %.4f)",
                prediction,
                confidence,
            )

        except Exception:
            logger.exception("V6 flow prediction failed")

    def _process_expired_flows(self, expired_flows):
        for flow in expired_flows:
            try:
                alerts = (
                    self.detection_engine.analyze_completed_flow(flow)
                )
                self._store_alerts(alerts)

                self._analyze_ml_flow(flow)

            except Exception:
                logger.exception("Completed-flow analysis failed")

    def _cleanup_worker(self):
        while not self._cleanup_stop.wait(self.cleanup_interval):
            try:
                expired = self.flow_aggregator.expire_idle_flows()

                if expired:
                    logger.info(
                        "Expired %d inactive flows",
                        len(expired),
                    )
                    self._process_expired_flows(expired)

            except Exception:
                logger.exception("NIDS cleanup cycle failed")

    def _start_cleanup_worker(self):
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
        with self._lock:
            if self._running:
                return

            if self._sniffer is not None:
                raise RuntimeError(
                    "Previous capture instance is not cleaned up"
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
                    raise TimeoutError(
                        "Packet capture initialization timed out"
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
                        logger.exception(
                            "Failed to stop partially initialized sniffer"
                        )

                raise

    def stop(self):
        """Stop capture and process remaining flows."""
        self._cleanup_stop.set()

        with self._lock:
            sniffer = self._sniffer
            self._sniffer = None
            self._running = False

        stop_error = None

        try:
            if sniffer is not None and sniffer.running:
                sniffer.stop(join=True)

        except Exception as error:
            stop_error = error
            logger.exception("Failed to stop packet capture")

        finally:
            cleanup_thread = self._cleanup_thread

            if (
                cleanup_thread is not None
                and cleanup_thread.is_alive()
            ):
                cleanup_thread.join()

            self._cleanup_thread = None

            remaining = self.flow_aggregator.get_active_flows()
            self.flow_aggregator.clear()

            if remaining:
                self._process_expired_flows(remaining)

        if stop_error is not None:
            raise RuntimeError(
                "NIDS packet capture did not stop cleanly"
            ) from stop_error

    def get_active_flows(self) -> list[dict]:
        return self.flow_aggregator.get_active_flows()

    def get_alerts(self) -> list[dict]:
        with self._lock:
            return list(self._alerts)

    def clear_alerts(self):
        with self._lock:
            self._alerts.clear()
