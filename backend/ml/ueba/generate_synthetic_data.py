
import csv
import random
from collections import Counter
from datetime import datetime, date, time, timedelta, timezone
from pathlib import Path


# =====================================================
# CONFIGURATION
# =====================================================

SEED = 42
NUM_USERS = 40
TOTAL_DAYS = 30
BASELINE_DAYS = 23

OUTPUT_DIR = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "ueba"
)

OUTPUT_FILE = OUTPUT_DIR / "synthetic_auth_events.csv"

random.seed(SEED)

COUNTRIES = [
    "IN", "US", "GB", "DE", "SG", "CA", "AU"
]

RESOURCES = [
    "dashboard",
    "customer_records",
    "financial_reports",
    "internal_documents",
    "employee_records",
    "source_code",
]

ANOMALY_TYPES = [
    "off_hours_login",
    "new_device",
    "foreign_country",
    "failed_login_burst",
    "bulk_download",
    "privilege_change",
]


# =====================================================
# EVENT HELPERS
# =====================================================

def random_timestamp(day, start_hour=8, end_hour=18):
    hour = random.randint(start_hour, end_hour)
    minute = random.randint(0, 59)
    second = random.randint(0, 59)

    return datetime.combine(
        day,
        time(hour, minute, second),
        tzinfo=timezone.utc,
    )


def make_event(
    user_id,
    timestamp,
    event_type,
    success,
    source_ip,
    country,
    device_id,
    resource="",
    bytes_transferred=0,
    is_anomaly=0,
    anomaly_type="",
    split="baseline",
):
    return {
        "user_id": user_id,
        "timestamp": timestamp.isoformat(),
        "event_type": event_type,
        "success": int(success),
        "source_ip": source_ip,
        "country": country,
        "device_id": device_id,
        "resource": resource,
        "bytes_transferred": bytes_transferred,
        "is_anomaly": is_anomaly,
        "anomaly_type": anomaly_type,
        "split": split,
    }


# =====================================================
# USER PROFILES
# =====================================================

def create_users():
    users = {}

    for index in range(1, NUM_USERS + 1):
        user_id = f"user_{index:03d}"

        users[user_id] = {
            "country": random.choice(COUNTRIES),
            "device": f"device_{index:03d}",
            "ip": f"10.10.{index}.{random.randint(2, 250)}",
        }

    return users


# =====================================================
# NORMAL ACTIVITY GENERATION
# =====================================================

def generate_normal_activity(user_id, profile, day, split):
    events = []

    timestamp = random_timestamp(day)

    events.append(
        make_event(
            user_id=user_id,
            timestamp=timestamp,
            event_type="login_success",
            success=True,
            source_ip=profile["ip"],
            country=profile["country"],
            device_id=profile["device"],
            split=split,
        )
    )

    # Generate ordinary user activity after login.
    for _ in range(random.randint(1, 4)):
        activity_time = timestamp + timedelta(
            minutes=random.randint(5, 240)
        )

        if random.random() < 0.75:
            event_type = "file_access"
            transferred = random.randint(1000, 50000)
        else:
            event_type = "file_download"
            transferred = random.randint(1000, 2000000)

        events.append(
            make_event(
                user_id=user_id,
                timestamp=activity_time,
                event_type=event_type,
                success=True,
                source_ip=profile["ip"],
                country=profile["country"],
                device_id=profile["device"],
                resource=random.choice(RESOURCES),
                bytes_transferred=transferred,
                split=split,
            )
        )

    # Occasional ordinary failed login.
    if random.random() < 0.03:
        events.append(
            make_event(
                user_id=user_id,
                timestamp=timestamp + timedelta(minutes=2),
                event_type="login_failure",
                success=False,
                source_ip=profile["ip"],
                country=profile["country"],
                device_id=profile["device"],
                split=split,
            )
        )

    return events


# =====================================================
# ANOMALOUS ACTIVITY GENERATION
# =====================================================

def generate_anomaly(user_id, profile, day, anomaly_type):
    events = []

    if anomaly_type == "off_hours_login":
        timestamp = random_timestamp(day, 0, 4)

        events.append(
            make_event(
                user_id,
                timestamp,
                "login_success",
                True,
                profile["ip"],
                profile["country"],
                profile["device"],
                is_anomaly=1,
                anomaly_type=anomaly_type,
                split="evaluation",
            )
        )

    elif anomaly_type == "new_device":
        events.append(
            make_event(
                user_id,
                random_timestamp(day),
                "login_success",
                True,
                profile["ip"],
                profile["country"],
                f"unknown_device_{random.randint(1000, 9999)}",
                is_anomaly=1,
                anomaly_type=anomaly_type,
                split="evaluation",
            )
        )

    elif anomaly_type == "foreign_country":
        foreign_countries = [
            country for country in COUNTRIES
            if country != profile["country"]
        ]

        events.append(
            make_event(
                user_id,
                random_timestamp(day),
                "login_success",
                True,
                "203.0.113." + str(random.randint(1, 254)),
                random.choice(foreign_countries),
                profile["device"],
                is_anomaly=1,
                anomaly_type=anomaly_type,
                split="evaluation",
            )
        )

    elif anomaly_type == "failed_login_burst":
        base_time = random_timestamp(day)

        # All five attempts share the same source IP.
        source_ip = (
            "198.51.100."
            + str(random.randint(1, 254))
        )

        for attempt in range(5):
            events.append(
                make_event(
                    user_id,
                    base_time + timedelta(seconds=attempt * 30),
                    "login_failure",
                    False,
                    source_ip,
                    profile["country"],
                    profile["device"],
                    is_anomaly=1,
                    anomaly_type=anomaly_type,
                    split="evaluation",
                )
            )

    elif anomaly_type == "bulk_download":
        events.append(
            make_event(
                user_id,
                random_timestamp(day),
                "file_download",
                True,
                profile["ip"],
                profile["country"],
                profile["device"],
                resource="financial_reports",
                bytes_transferred=random.randint(
                    100_000_000,
                    500_000_000,
                ),
                is_anomaly=1,
                anomaly_type=anomaly_type,
                split="evaluation",
            )
        )

    elif anomaly_type == "privilege_change":
        events.append(
            make_event(
                user_id,
                random_timestamp(day),
                "privilege_change",
                True,
                profile["ip"],
                profile["country"],
                profile["device"],
                resource="administrator_access",
                is_anomaly=1,
                anomaly_type=anomaly_type,
                split="evaluation",
            )
        )

    return events


# =====================================================
# MAIN DATASET GENERATOR
# =====================================================

def generate_dataset():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    users = create_users()

    all_events = []

    start_date = date(2026, 11, 1)

    # Generate ordinary behavior across all 30 days.
    for day_index in range(TOTAL_DAYS):
        current_day = start_date + timedelta(days=day_index)

        split = (
            "baseline"
            if day_index < BASELINE_DAYS
            else "evaluation"
        )

        for user_id, profile in users.items():
            all_events.extend(
                generate_normal_activity(
                    user_id,
                    profile,
                    current_day,
                    split,
                )
            )

    # Inject anomalies only into evaluation period.
    for user_id, profile in users.items():
        anomaly_count = random.randint(1, 2)

        for _ in range(anomaly_count):
            day_index = random.randint(
                BASELINE_DAYS,
                TOTAL_DAYS - 1,
            )

            current_day = start_date + timedelta(
                days=day_index
            )

            anomaly_type = random.choice(ANOMALY_TYPES)

            all_events.extend(
                generate_anomaly(
                    user_id,
                    profile,
                    current_day,
                    anomaly_type,
                )
            )

    # Sort chronologically.
    all_events.sort(
        key=lambda event: event["timestamp"]
    )

    fieldnames = [
        "event_id",
        "user_id",
        "timestamp",
        "event_type",
        "success",
        "source_ip",
        "country",
        "device_id",
        "resource",
        "bytes_transferred",
        "is_anomaly",
        "anomaly_type",
        "split",
    ]

    for index, event in enumerate(all_events, start=1):
        event["event_id"] = f"evt_{index:07d}"

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()
        writer.writerows(all_events)

    # =================================================
    # DATASET SUMMARY
    # =================================================

    split_counts = Counter(
        event["split"] for event in all_events
    )

    anomaly_counts = Counter(
        event["anomaly_type"]
        for event in all_events
        if event["is_anomaly"] == 1
    )

    print("\n====================================")
    print("SYNTHETIC UEBA DATASET GENERATED")
    print("====================================")

    print("Users:", len(users))
    print("Total events:", len(all_events))

    print(
        "Normal events:",
        sum(
            event["is_anomaly"] == 0
            for event in all_events
        ),
    )

    print(
        "Anomalous events:",
        sum(
            event["is_anomaly"] == 1
            for event in all_events
        ),
    )

    print("Baseline events:", split_counts["baseline"])
    print("Evaluation events:", split_counts["evaluation"])

    print("\nAnomaly categories:")

    for category, count in sorted(anomaly_counts.items()):
        print(f"{category}: {count}")

    print("\nOutput file:")
    print(OUTPUT_FILE)

    print("\nRandom seed:", SEED)


if __name__ == "__main__":
    generate_dataset()
