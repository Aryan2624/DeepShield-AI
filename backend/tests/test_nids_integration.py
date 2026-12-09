
from fastapi.testclient import TestClient
from scapy.all import IP, TCP, UDP

from app.main import app
from app.api.nids_analysis import nids_service

from ml.intrusion_detection.detection_engine import DetectionEngine


client = TestClient(app)


def test_nids_all_detection_rules_pipeline():
    """Test all three detection rules through the packet pipeline."""

    nids_service.clear_alerts()
    nids_service.detection_engine.reset()

    engine = nids_service.detection_engine

    original_thresholds = {
        "syn": engine.syn_threshold,
        "port_scan": engine.port_scan_threshold,
        "traffic": engine.packet_threshold,
    }

    try:
        # Configure thresholds for controlled testing.
        engine.syn_threshold = 3
        engine.port_scan_threshold = 5
        engine.packet_threshold = 100

        # --------------------------------------------------
        # TEST 1: TCP SYN FLOOD
        # --------------------------------------------------

        syn_packet = (
            IP(src="192.0.2.50", dst="192.0.2.1")
            / TCP(sport=50000, dport=443, flags="S")
        )

        for _ in range(3):
            nids_service.process_packet(syn_packet)

        # --------------------------------------------------
        # TEST 2: PORT SCAN
        # --------------------------------------------------

        # Prevent SYN flood detection for this test source.
        engine.syn_threshold = 100

        for port in [21, 22, 23, 80, 443]:
            packet = (
                IP(src="192.0.2.60", dst="192.0.2.1")
                / TCP(
                    sport=51000 + port,
                    dport=port,
                    flags="S",
                )
            )

            nids_service.process_packet(packet)

        # --------------------------------------------------
        # TEST 3: HIGH TRAFFIC VOLUME
        # --------------------------------------------------

        engine.packet_threshold = 4

        traffic_packet = (
            IP(src="192.0.2.70", dst="192.0.2.1")
            / UDP(sport=53000, dport=53)
        )

        for _ in range(4):
            nids_service.process_packet(traffic_packet)

        # --------------------------------------------------
        # DEBUG: DISPLAY GENERATED ALERTS
        # --------------------------------------------------

        print("\nDEBUG ALERTS:")

        for alert in nids_service.get_alerts():
            print(
                alert["attack_type"],
                "|",
                alert["source_ip"],
                "|",
                alert["severity"],
            )

        # --------------------------------------------------
        # VERIFY FASTAPI ALERTS ENDPOINT
        # --------------------------------------------------

        response = client.get("/api/nids/alerts")

        assert response.status_code == 200

        result = response.json()

        assert result["success"] is True
        assert result["count"] == 3

        alerts = result["data"]

        attack_types = {
            alert["attack_type"]
            for alert in alerts
        }

        assert "TCP_SYN_FLOOD" in attack_types
        assert "PORT_SCAN" in attack_types
        assert "HIGH_TRAFFIC_VOLUME" in attack_types

        print("\nAll NIDS packet pipeline tests passed!")
        print("SYN flood: PASS")
        print("Port scan: PASS")
        print("High traffic: PASS")
        print("Total alerts:", result["count"])

    finally:
        # Restore original configuration.
        engine.syn_threshold = original_thresholds["syn"]
        engine.port_scan_threshold = original_thresholds["port_scan"]
        engine.packet_threshold = original_thresholds["traffic"]

        nids_service.clear_alerts()
        engine.reset()


def test_udp_flood_detection():
    """Verify UDP flood detection and duplicate alert suppression."""

    engine = DetectionEngine(
        udp_threshold=3,
        udp_window=10,
    )

    flow = {
        "src_ip": "192.0.2.80",
        "dst_ip": "192.0.2.1",
        "src_port": 53000,
        "dst_port": 53,
        "protocol": 17,
        "syn_count": 0,
        "packet_count": 1,
    }

    alerts = []

    # Send three UDP packet events.
    for _ in range(3):
        alerts.extend(engine.analyze_flow(flow))

    # Verify UDP flood alert.
    assert len(alerts) == 1
    assert alerts[0]["attack_type"] == "UDP_FLOOD"
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["evidence"]["udp_packets"] == 3

    # Further packets must not create duplicate alerts.
    duplicate_alerts = engine.analyze_flow(flow)

    assert duplicate_alerts == []

    print("\nUDP flood detection: PASS")
    print("Duplicate alert suppression: PASS")


def test_live_udp_flood_pipeline():
    """Verify UDP flood detection through the NIDS packet-processing pipeline."""

    nids_service.clear_alerts()
    nids_service.detection_engine.reset()

    engine = nids_service.detection_engine

    original_thresholds = {
        "udp": engine.udp_threshold,
        "traffic": engine.packet_threshold,
    }

    try:
        # Configure controlled test thresholds.
        engine.udp_threshold = 3
        engine.packet_threshold = 100

        udp_packet = (
            IP(src="192.0.2.90", dst="192.0.2.1")
            / UDP(sport=54000, dport=53)
        )

        # Process three UDP packets through the actual NIDS service.
        for _ in range(3):
            nids_service.process_packet(udp_packet)

        # Retrieve generated alerts.
        alerts = nids_service.get_alerts()

        udp_alerts = [
            alert
            for alert in alerts
            if alert["attack_type"] == "UDP_FLOOD"
        ]

        # Verify alert generation.
        assert len(udp_alerts) == 1
        assert udp_alerts[0]["source_ip"] == "192.0.2.90"
        assert udp_alerts[0]["severity"] == "HIGH"

        print("\nLive UDP pipeline test: PASS")
        print("UDP flood alert generated successfully.")

    finally:
        # Restore original configuration and clean test state.
        engine.udp_threshold = original_thresholds["udp"]
        engine.packet_threshold = original_thresholds["traffic"]

        nids_service.clear_alerts()
        engine.reset()
def test_alert_cooldown_and_expiry(monkeypatch):
    """Verify duplicate suppression and alert generation after cooldown."""

    import ml.intrusion_detection.detection_engine as detection_module

    # Start with a 60-second cooldown.
    engine = DetectionEngine(
        udp_threshold=2,
        udp_window=10,
        alert_cooldown=60,
    )

    # Control the clock for deterministic testing.
    fake_time = [1000.0]
    monkeypatch.setattr(
        detection_module,
        "time",
        lambda: fake_time[0],
    )

    flow = {
        "src_ip": "192.0.2.100",
        "dst_ip": "192.0.2.1",
        "src_port": 55000,
        "dst_port": 53,
        "protocol": 17,
        "syn_count": 0,
        "packet_count": 1,
    }

    # First two packets should generate one alert.
    alerts = []
    alerts.extend(engine.analyze_flow(flow))
    alerts.extend(engine.analyze_flow(flow))

    assert len(alerts) == 1
    assert alerts[0]["attack_type"] == "UDP_FLOOD"

    # Another packet during cooldown must not generate an alert.
    fake_time[0] = 1030.0

    assert engine.analyze_flow(flow) == []

    # After cooldown expires, two packets should trigger a new alert.
    fake_time[0] = 1061.0

    engine.analyze_flow(flow)
    new_alerts = engine.analyze_flow(flow)

    assert len(new_alerts) == 1
    assert new_alerts[0]["attack_type"] == "UDP_FLOOD"

    print("\nAlert cooldown test: PASS")
    print("Duplicate suppression: PASS")
    print("Cooldown expiry: PASS")
