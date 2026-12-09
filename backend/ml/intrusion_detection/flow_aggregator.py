
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Optional
import time


@dataclass
class NetworkFlow:
    """Represent one bidirectional network connection."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: int

    first_seen: float
    last_seen: float

    # Combined statistics
    packet_count: int = 0
    byte_count: int = 0

    # Directional statistics
    forward_packet_count: int = 0
    forward_byte_count: int = 0
    reverse_packet_count: int = 0
    reverse_byte_count: int = 0

    # TCP flag statistics
    syn_count: int = 0
    syn_ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    ack_count: int = 0
    psh_count: int = 0
    urg_count: int = 0
    ece_count: int = 0
    cwr_count: int = 0

    @property
    def duration_seconds(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def average_packet_size(self) -> float:
        if self.packet_count == 0:
            return 0.0
        return self.byte_count / self.packet_count

    @property
    def packets_per_second(self) -> float:
        duration = self.duration_seconds
        if duration <= 0:
            return 0.0
        return self.packet_count / duration

    @property
    def bytes_per_second(self) -> float:
        duration = self.duration_seconds
        if duration <= 0:
            return 0.0
        return self.byte_count / duration

    @property
    def forward_reverse_byte_ratio(self) -> float:
        if self.reverse_byte_count == 0:
            return float(self.forward_byte_count) if self.forward_byte_count else 0.0
        return self.forward_byte_count / self.reverse_byte_count

    @property
    def forward_reverse_packet_ratio(self) -> float:
        if self.reverse_packet_count == 0:
            return float(self.forward_packet_count) if self.forward_packet_count else 0.0
        return self.forward_packet_count / self.reverse_packet_count

    def to_dict(self) -> dict:
        """Convert flow statistics into an API-friendly dictionary."""

        return {
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,

            "first_seen": datetime.fromtimestamp(
                self.first_seen, timezone.utc
            ).isoformat(),

            "last_seen": datetime.fromtimestamp(
                self.last_seen, timezone.utc
            ).isoformat(),

            "duration_seconds": round(self.duration_seconds, 6),

            "packet_count": self.packet_count,
            "byte_count": self.byte_count,

            "forward_packet_count": self.forward_packet_count,
            "forward_byte_count": self.forward_byte_count,
            "reverse_packet_count": self.reverse_packet_count,
            "reverse_byte_count": self.reverse_byte_count,

            "average_packet_size": round(self.average_packet_size, 6),
            "packets_per_second": round(self.packets_per_second, 6),
            "bytes_per_second": round(self.bytes_per_second, 6),

            "forward_reverse_byte_ratio": round(
                self.forward_reverse_byte_ratio, 6
            ),
            "forward_reverse_packet_ratio": round(
                self.forward_reverse_packet_ratio, 6
            ),

            "syn_count": self.syn_count,
            "syn_ack_count": self.syn_ack_count,
            "fin_count": self.fin_count,
            "rst_count": self.rst_count,
            "ack_count": self.ack_count,
            "psh_count": self.psh_count,
            "urg_count": self.urg_count,
            "ece_count": self.ece_count,
            "cwr_count": self.cwr_count,
        }


class FlowAggregator:
    """Aggregate packets into bidirectional network flows."""

    def __init__(self, idle_timeout: int = 60):
        if idle_timeout <= 0:
            raise ValueError("idle_timeout must be positive")

        self.idle_timeout = idle_timeout
        self._flows = {}
        self._lock = Lock()

    @staticmethod
    def _make_key(
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        protocol,
    ):
        """Create a direction-independent flow key."""

        endpoints = tuple(sorted((
            (src_ip, src_port),
            (dst_ip, dst_port),
        )))

        return protocol, endpoints

    def add_packet(
        self,
        src_ip: str,
        dst_ip: str,
        protocol: int,
        packet_size: int,
        src_port: int = 0,
        dst_port: int = 0,
        tcp_flags: Optional[int] = None,
        timestamp: Optional[float] = None,
    ) -> dict:
        """Add a packet to its corresponding bidirectional flow."""

        if not isinstance(src_ip, str) or not src_ip.strip():
            raise ValueError("A valid source IP is required")

        if not isinstance(dst_ip, str) or not dst_ip.strip():
            raise ValueError("A valid destination IP is required")

        if not isinstance(protocol, int) or isinstance(protocol, bool):
            raise ValueError("Protocol must be an integer")

        if not 0 <= protocol <= 255:
            raise ValueError("Invalid IP protocol number")

        if not isinstance(packet_size, int) or isinstance(packet_size, bool):
            raise ValueError("packet_size must be an integer")

        if packet_size < 0:
            raise ValueError("packet_size cannot be negative")

        for port in (src_port, dst_port):
            if not isinstance(port, int) or isinstance(port, bool):
                raise ValueError("Ports must be integers")
            if not 0 <= port <= 65535:
                raise ValueError("Invalid port")

        if tcp_flags is not None:
            if not isinstance(tcp_flags, int) or isinstance(tcp_flags, bool):
                raise ValueError("TCP flags must be an integer")
            if not 0 <= tcp_flags <= 255:
                raise ValueError("Invalid TCP flags")

        timestamp = time.time() if timestamp is None else timestamp

        if (
            not isinstance(timestamp, (int, float))
            or isinstance(timestamp, bool)
            or not float("-inf") < timestamp < float("inf")
        ):
            raise ValueError("timestamp must be a finite number")

        timestamp = float(timestamp)

        key = self._make_key(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol,
        )

        with self._lock:
            flow = self._flows.get(key)

            if flow is None:
                flow = NetworkFlow(
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    protocol=protocol,
                    first_seen=timestamp,
                    last_seen=timestamp,
                )
                self._flows[key] = flow

            is_forward = (
                src_ip == flow.src_ip
                and src_port == flow.src_port
                and dst_ip == flow.dst_ip
                and dst_port == flow.dst_port
            )

            flow.first_seen = min(flow.first_seen, timestamp)
            flow.last_seen = max(flow.last_seen, timestamp)

            flow.packet_count += 1
            flow.byte_count += packet_size

            if is_forward:
                flow.forward_packet_count += 1
                flow.forward_byte_count += packet_size
            else:
                flow.reverse_packet_count += 1
                flow.reverse_byte_count += packet_size

            if protocol == 6 and tcp_flags is not None:
                syn = bool(tcp_flags & 0x02)
                ack = bool(tcp_flags & 0x10)

                if syn and not ack:
                    flow.syn_count += 1

                if syn and ack:
                    flow.syn_ack_count += 1

                if tcp_flags & 0x01:
                    flow.fin_count += 1

                if tcp_flags & 0x04:
                    flow.rst_count += 1

                if ack:
                    flow.ack_count += 1

                if tcp_flags & 0x08:
                    flow.psh_count += 1

                if tcp_flags & 0x20:
                    flow.urg_count += 1

                if tcp_flags & 0x40:
                    flow.ece_count += 1

                if tcp_flags & 0x80:
                    flow.cwr_count += 1

            return flow.to_dict()

    def get_active_flows(self) -> list[dict]:
        """Return all currently tracked flows."""

        with self._lock:
            return [
                flow.to_dict()
                for flow in self._flows.values()
            ]

    def expire_idle_flows(
        self,
        current_time: Optional[float] = None,
    ) -> list[dict]:
        """Remove idle flows and return them for further analysis."""

        current_time = time.time() if current_time is None else current_time

        if (
            not isinstance(current_time, (int, float))
            or isinstance(current_time, bool)
            or not float("-inf") < current_time < float("inf")
        ):
            raise ValueError("current_time must be a finite number")

        expired = []

        with self._lock:
            expired_keys = [
                key
                for key, flow in self._flows.items()
                if current_time - flow.last_seen >= self.idle_timeout
            ]

            for key in expired_keys:
                expired_flow = self._flows.pop(key)
                expired.append(expired_flow.to_dict())

        return expired

    def clear(self):
        """Remove all tracked flows."""

        with self._lock:
            self._flows.clear()

    @property
    def flow_count(self) -> int:
        """Return the number of currently tracked flows."""

        with self._lock:
            return len(self._flows)
