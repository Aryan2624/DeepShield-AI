
from collections import defaultdict, deque
from datetime import datetime, timezone
from threading import Lock
from time import time


class DetectionEngine:
    """Rule-based network intrusion detection engine."""

    def __init__(
        self,
        syn_threshold=100,
        syn_window=10,
        port_scan_threshold=20,
        port_scan_window=30,
        packet_threshold=1000,
        traffic_window=60,
        udp_threshold=500,
        udp_window=10,
        alert_cooldown=60,
        flow_packet_rate_threshold=500,
        flow_byte_rate_threshold=1_000_000,
        flow_rst_threshold=10,
    ):
        self.syn_threshold = syn_threshold
        self.syn_window = syn_window

        self.port_scan_threshold = port_scan_threshold
        self.port_scan_window = port_scan_window

        self.packet_threshold = packet_threshold
        self.traffic_window = traffic_window

        self.udp_threshold = udp_threshold
        self.udp_window = udp_window

        self.flow_packet_rate_threshold = flow_packet_rate_threshold
        self.flow_byte_rate_threshold = flow_byte_rate_threshold
        self.flow_rst_threshold = flow_rst_threshold

        if alert_cooldown < 0:
            raise ValueError("alert_cooldown cannot be negative")

        self.alert_cooldown = alert_cooldown

        self._lock = Lock()

        self._syn_events = defaultdict(deque)
        self._port_events = defaultdict(deque)
        self._traffic_events = defaultdict(deque)
        self._udp_events = defaultdict(deque)

        self._alert_times = {}

    @staticmethod
    def _create_alert(
        source_ip,
        attack_type,
        severity,
        description,
        evidence,
    ):
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": source_ip,
            "attack_type": attack_type,
            "severity": severity,
            "description": description,
            "evidence": evidence,
        }

    def _should_alert(self, attack_key, current_time):
        last_alert_time = self._alert_times.get(attack_key)

        if last_alert_time is not None:
            elapsed = current_time - last_alert_time

            if elapsed < self.alert_cooldown:
                return False

        self._alert_times[attack_key] = current_time
        return True

    def _record_syn(self, flow, current_time):
        source_ip = flow["src_ip"]
        events = self._syn_events[source_ip]
        events.append(current_time)

        while events and current_time - events[0] > self.syn_window:
            events.popleft()

        if len(events) < self.syn_threshold:
            return None

        alert_key = ("TCP_SYN_FLOOD", source_ip)

        if not self._should_alert(alert_key, current_time):
            return None

        return self._create_alert(
            source_ip,
            "TCP_SYN_FLOOD",
            "HIGH",
            "High volume of initial TCP SYN packets detected.",
            {
                "syn_packets": len(events),
                "window_seconds": self.syn_window,
                "threshold": self.syn_threshold,
            },
        )

    def _record_port_scan(self, flow, current_time):
        source_ip = flow["src_ip"]
        events = self._port_events[source_ip]

        events.append((current_time, int(flow["dst_port"])))

        while (
            events
            and current_time - events[0][0] > self.port_scan_window
        ):
            events.popleft()

        unique_ports = {port for _, port in events}

        if len(unique_ports) < self.port_scan_threshold:
            return None

        alert_key = ("PORT_SCAN", source_ip)

        if not self._should_alert(alert_key, current_time):
            return None

        return self._create_alert(
            source_ip,
            "PORT_SCAN",
            "MEDIUM",
            "Connections to many distinct destination ports detected.",
            {
                "unique_destination_ports": len(unique_ports),
                "window_seconds": self.port_scan_window,
                "threshold": self.port_scan_threshold,
            },
        )

    def _record_traffic(self, flow, current_time):
        source_ip = flow["src_ip"]
        events = self._traffic_events[source_ip]

        packet_count = max(1, int(flow.get("packet_count", 1)))
        events.append((current_time, packet_count))

        while (
            events
            and current_time - events[0][0] > self.traffic_window
        ):
            events.popleft()

        total_packets = sum(count for _, count in events)

        if total_packets < self.packet_threshold:
            return None

        alert_key = ("HIGH_TRAFFIC_VOLUME", source_ip)

        if not self._should_alert(alert_key, current_time):
            return None

        return self._create_alert(
            source_ip,
            "HIGH_TRAFFIC_VOLUME",
            "MEDIUM",
            "Unusually high packet volume detected.",
            {
                "packet_count": total_packets,
                "window_seconds": self.traffic_window,
                "threshold": self.packet_threshold,
            },
        )

    def _record_udp(self, flow, current_time):
        source_ip = flow["src_ip"]
        events = self._udp_events[source_ip]
        events.append(current_time)

        while events and current_time - events[0] > self.udp_window:
            events.popleft()

        if len(events) < self.udp_threshold:
            return None

        alert_key = ("UDP_FLOOD", source_ip)

        if not self._should_alert(alert_key, current_time):
            return None

        return self._create_alert(
            source_ip,
            "UDP_FLOOD",
            "HIGH",
            "High volume of UDP packets detected from one source IP.",
            {
                "udp_packets": len(events),
                "window_seconds": self.udp_window,
                "threshold": self.udp_threshold,
            },
        )

    def analyze_flow(self, flow):
        """Analyze one packet event and return generated alerts."""

        if not isinstance(flow, dict):
            raise TypeError("flow must be a dictionary")

        required_fields = ("src_ip", "dst_port", "protocol")

        for field in required_fields:
            if field not in flow:
                raise ValueError(f"Missing required flow field: {field}")

        protocol = int(flow["protocol"])
        syn_count = int(flow.get("syn_count", 0))

        if syn_count < 0:
            raise ValueError("syn_count cannot be negative")

        current_time = time()
        alerts = []

        with self._lock:
            if protocol == 6 and syn_count > 0:
                alert = self._record_syn(flow, current_time)
                if alert:
                    alerts.append(alert)

                alert = self._record_port_scan(flow, current_time)
                if alert:
                    alerts.append(alert)

            if protocol == 17:
                alert = self._record_udp(flow, current_time)
                if alert:
                    alerts.append(alert)

            alert = self._record_traffic(flow, current_time)
            if alert:
                alerts.append(alert)

        return alerts

    def analyze_completed_flow(self, flow):
        """Analyze aggregate statistics from one expired network flow."""

        if not isinstance(flow, dict):
            raise TypeError("flow must be a dictionary")

        required_fields = ("src_ip", "protocol", "packet_count", "byte_count")

        for field in required_fields:
            if field not in flow:
                raise ValueError(f"Missing required flow field: {field}")

        source_ip = flow["src_ip"]
        protocol = int(flow["protocol"])
        packet_count = int(flow["packet_count"])
        byte_count = int(flow["byte_count"])

        if not source_ip:
            raise ValueError("src_ip cannot be empty")

        if packet_count < 0 or byte_count < 0:
            raise ValueError("Flow counters cannot be negative")

        duration = float(flow.get("duration_seconds", 0))
        packet_rate = float(flow.get("packets_per_second", 0))
        byte_rate = float(flow.get("bytes_per_second", 0))
        rst_count = int(flow.get("rst_count", 0))

        if duration < 0 or packet_rate < 0 or byte_rate < 0:
            raise ValueError("Flow statistics cannot be negative")

        if rst_count < 0:
            raise ValueError("rst_count cannot be negative")

        alerts = []

        with self._lock:
            # Rule 1: Unusually high packet rate in one flow.
            if (
                duration > 0
                and packet_rate >= self.flow_packet_rate_threshold
            ):
                key = ("HIGH_FLOW_PACKET_RATE", source_ip)

                if self._should_alert(key, time()):
                    alerts.append(
                        self._create_alert(
                            source_ip,
                            "HIGH_FLOW_PACKET_RATE",
                            "HIGH",
                            "An individual network flow has an unusually high packet rate.",
                            {
                                "packets_per_second": packet_rate,
                                "threshold": self.flow_packet_rate_threshold,
                                "packet_count": packet_count,
                                "duration_seconds": duration,
                            },
                        )
                    )

            # Rule 2: Unusually high byte rate in one flow.
            if (
                duration > 0
                and byte_rate >= self.flow_byte_rate_threshold
            ):
                key = ("HIGH_FLOW_BYTE_RATE", source_ip)

                if self._should_alert(key, time()):
                    alerts.append(
                        self._create_alert(
                            source_ip,
                            "HIGH_FLOW_BYTE_RATE",
                            "MEDIUM",
                            "An individual network flow has an unusually high data transfer rate.",
                            {
                                "bytes_per_second": byte_rate,
                                "threshold": self.flow_byte_rate_threshold,
                                "byte_count": byte_count,
                                "duration_seconds": duration,
                            },
                        )
                    )

            # Rule 3: Excessive TCP reset packets in one flow.
            if protocol == 6 and rst_count >= self.flow_rst_threshold:
                key = ("EXCESSIVE_TCP_RESETS", source_ip)

                if self._should_alert(key, time()):
                    alerts.append(
                        self._create_alert(
                            source_ip,
                            "EXCESSIVE_TCP_RESETS",
                            "MEDIUM",
                            "An unusually high number of TCP reset packets was observed in one flow.",
                            {
                                "rst_count": rst_count,
                                "threshold": self.flow_rst_threshold,
                                "packet_count": packet_count,
                            },
                        )
                    )

        return alerts

    def reset(self):
        """Reset detection history and alert cooldown state."""

        with self._lock:
            self._syn_events.clear()
            self._port_events.clear()
            self._traffic_events.clear()
            self._udp_events.clear()
            self._alert_times.clear()
