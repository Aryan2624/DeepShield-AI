
import json
import sqlite3
from pathlib import Path
from uuid import uuid4
from datetime import datetime, timezone, timedelta
from typing import Any
from collections import Counter


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "deepshield.db"


# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------

def get_connection():
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        str(DB_PATH),
        timeout=10,
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

def init_db():
    with get_connection() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                source_fingerprint TEXT,
                timestamp TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                severity TEXT NOT NULL,
                threat_detected INTEGER NOT NULL,
                detectors_triggered TEXT NOT NULL,
                corroboration_bonus INTEGER NOT NULL,
                reasons TEXT NOT NULL,
                findings TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        columns = {
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(security_alerts)"
            ).fetchall()
        }

        if "source_fingerprint" not in columns:
            conn.execute("""
                ALTER TABLE security_alerts
                ADD COLUMN source_fingerprint TEXT
            """)

        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_alerts_source_fingerprint
            ON security_alerts(source_fingerprint)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_severity
            ON security_alerts(severity)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_status
            ON security_alerts(status)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
            ON security_alerts(timestamp)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS incident_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                action_type TEXT NOT NULL,
                notes TEXT NOT NULL,
                actor TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (alert_id)
                    REFERENCES security_alerts(id)
                    ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_incident_actions_alert_id
            ON incident_actions(alert_id)
        """)


# --------------------------------------------------
# ALERT SERIALIZATION
# --------------------------------------------------

def serialize_alert(row):
    if row is None:
        return None

    alert = dict(row)

    alert["threat_detected"] = bool(
        alert["threat_detected"]
    )

    alert["detectors_triggered"] = json.loads(
        alert["detectors_triggered"]
    )

    alert["reasons"] = json.loads(
        alert["reasons"]
    )

    alert["findings"] = json.loads(
        alert["findings"]
    )

    return alert


# --------------------------------------------------
# CREATE ALERT
# --------------------------------------------------

def create_alert(
    event: dict[str, Any],
    source_fingerprint: str | None = None,
) -> dict[str, Any]:

    init_db()

    event_id = str(uuid4())
    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:

        if source_fingerprint:

            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO security_alerts (
                    event_id,
                    source_fingerprint,
                    timestamp,
                    risk_score,
                    severity,
                    threat_detected,
                    detectors_triggered,
                    corroboration_bonus,
                    reasons,
                    findings,
                    status,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (
                    event_id,
                    source_fingerprint,
                    event["timestamp"],
                    event["risk_score"],
                    event["severity"],
                    int(bool(event["threat_detected"])),
                    json.dumps(event["detectors_triggered"]),
                    event["corroboration_bonus"],
                    json.dumps(event["reasons"]),
                    json.dumps(event["findings"]),
                    now,
                    now,
                ),
            )

            if cursor.rowcount == 0:

                existing = conn.execute(
                    """
                    SELECT *
                    FROM security_alerts
                    WHERE source_fingerprint = ?
                    """,
                    (source_fingerprint,),
                ).fetchone()

                if existing is None:
                    raise RuntimeError(
                        "Duplicate alert detected but existing record was not found."
                    )

                old = dict(existing)

                # Merge detector names without duplicates.
                detectors = list(dict.fromkeys(
                    json.loads(old["detectors_triggered"])
                    + event["detectors_triggered"]
                ))

                # Merge reasons without duplicates.
                reasons = list(dict.fromkeys(
                    json.loads(old["reasons"])
                    + event["reasons"]
                ))

                # Merge findings without duplicate JSON objects.
                findings = json.loads(old["findings"])

                existing_findings = {
                    json.dumps(item, sort_keys=True)
                    for item in findings
                }

                for finding in event["findings"]:
                    key = json.dumps(finding, sort_keys=True)

                    if key not in existing_findings:
                        findings.append(finding)
                        existing_findings.add(key)

                # Retain the highest observed risk score.
                old_score = int(old["risk_score"])
                incoming_score = int(event["risk_score"])

                new_score = max(
                    old_score,
                    incoming_score,
                )

                # Keep severity associated with the highest score.
                if incoming_score > old_score:
                    severity = event["severity"]
                else:
                    severity = old["severity"]

                conn.execute(
                    """
                    UPDATE security_alerts
                    SET
                        timestamp = ?,
                        risk_score = ?,
                        severity = ?,
                        threat_detected = ?,
                        detectors_triggered = ?,
                        corroboration_bonus = ?,
                        reasons = ?,
                        findings = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        max(
                            old["timestamp"],
                            event["timestamp"],
                        ),
                        new_score,
                        severity,
                        int(
                            bool(old["threat_detected"])
                            or bool(event["threat_detected"])
                        ),
                        json.dumps(detectors),
                        max(
                            int(old["corroboration_bonus"]),
                            int(event["corroboration_bonus"]),
                        ),
                        json.dumps(reasons),
                        json.dumps(findings),
                        now,
                        old["id"],
                    ),
                )

        else:

            conn.execute(
                """
                INSERT INTO security_alerts (
                    event_id,
                    timestamp,
                    risk_score,
                    severity,
                    threat_detected,
                    detectors_triggered,
                    corroboration_bonus,
                    reasons,
                    findings,
                    status,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (
                    event_id,
                    event["timestamp"],
                    event["risk_score"],
                    event["severity"],
                    int(bool(event["threat_detected"])),
                    json.dumps(event["detectors_triggered"]),
                    event["corroboration_bonus"],
                    json.dumps(event["reasons"]),
                    json.dumps(event["findings"]),
                    now,
                    now,
                ),
            )

        if source_fingerprint:
            row = conn.execute(
                """
                SELECT *
                FROM security_alerts
                WHERE source_fingerprint = ?
                """,
                (source_fingerprint,),
            ).fetchone()

        else:
            row = conn.execute(
                """
                SELECT *
                FROM security_alerts
                WHERE event_id = ?
                """,
                (event_id,),
            ).fetchone()

    return serialize_alert(row)


# --------------------------------------------------
# LIST AND FILTER ALERTS
# --------------------------------------------------

def list_alerts(
    limit: int = 50,
    offset: int = 0,
    severity: str | None = None,
    status: str | None = None,
):

    init_db()

    conditions = []
    params = []

    if severity:
        conditions.append("severity = ?")
        params.append(severity.upper())

    if status:
        conditions.append("status = ?")
        params.append(status.upper())

    where_clause = (
        "WHERE " + " AND ".join(conditions)
        if conditions else ""
    )

    with get_connection() as conn:

        total = conn.execute(
            f"""
            SELECT COUNT(*)
            FROM security_alerts
            {where_clause}
            """,
            params,
        ).fetchone()[0]

        rows = conn.execute(
            f"""
            SELECT *
            FROM security_alerts
            {where_clause}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            params + [limit, offset],
        ).fetchall()

    return {
        "items": [
            serialize_alert(row)
            for row in rows
        ],
        "total": total,
    }


# --------------------------------------------------
# GET INDIVIDUAL ALERT
# --------------------------------------------------

def get_alert(alert_id: int):

    init_db()

    with get_connection() as conn:

        row = conn.execute(
            """
            SELECT *
            FROM security_alerts
            WHERE id = ?
            """,
            (alert_id,),
        ).fetchone()

    return serialize_alert(row)


# --------------------------------------------------
# UPDATE ALERT STATUS
# --------------------------------------------------

def update_alert_status(
    alert_id: int,
    new_status: str,
):

    init_db()

    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:

        cursor = conn.execute(
            """
            UPDATE security_alerts
            SET status = ?, updated_at = ?
            WHERE id = ?
            """,
            (new_status, now, alert_id),
        )

        if cursor.rowcount == 0:
            return None

        row = conn.execute(
            """
            SELECT *
            FROM security_alerts
            WHERE id = ?
            """,
            (alert_id,),
        ).fetchone()

    return serialize_alert(row)


# --------------------------------------------------
# ADD INCIDENT ACTION
# --------------------------------------------------

def add_incident_action(
    alert_id: int,
    action_type: str,
    notes: str,
    actor: str | None = None,
) -> dict[str, Any] | None:

    init_db()

    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:

        alert = conn.execute(
            """
            SELECT id
            FROM security_alerts
            WHERE id = ?
            """,
            (alert_id,),
        ).fetchone()

        if alert is None:
            return None

        cursor = conn.execute(
            """
            INSERT INTO incident_actions (
                alert_id,
                action_type,
                notes,
                actor,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                action_type,
                notes,
                actor,
                now,
            ),
        )

        row = conn.execute(
            """
            SELECT
                id,
                alert_id,
                action_type,
                notes,
                actor,
                created_at
            FROM incident_actions
            WHERE id = ?
            """,
            (cursor.lastrowid,),
        ).fetchone()

    return dict(row) if row else None


# --------------------------------------------------
# GET INCIDENT ACTION HISTORY
# --------------------------------------------------

def get_incident_actions(
    alert_id: int,
) -> list[dict[str, Any]]:

    init_db()

    with get_connection() as conn:

        rows = conn.execute(
            """
            SELECT
                id,
                alert_id,
                action_type,
                notes,
                actor,
                created_at
            FROM incident_actions
            WHERE alert_id = ?
            ORDER BY id ASC
            """,
            (alert_id,),
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# --------------------------------------------------
# SOC ANALYTICS
# --------------------------------------------------

def get_alert_analytics(days: int = 7):

    init_db()

    if days < 1:
        raise ValueError("days must be at least 1")

    now = datetime.now(timezone.utc)

    start_date = (
        now.date() - timedelta(days=days - 1)
    )

    cutoff = datetime.combine(
        start_date,
        datetime.min.time(),
        tzinfo=timezone.utc,
    ).isoformat()

    with get_connection() as conn:

        all_time_total = conn.execute(
            """
            SELECT COUNT(*)
            FROM security_alerts
            """
        ).fetchone()[0]

        rows = conn.execute(
            """
            SELECT
                timestamp,
                risk_score,
                severity,
                status,
                detectors_triggered
            FROM security_alerts
            WHERE timestamp >= ?
            ORDER BY timestamp ASC
            """,
            (cutoff,),
        ).fetchall()

        critical_rows = conn.execute(
            """
            SELECT
                id,
                event_id,
                timestamp,
                risk_score,
                severity,
                status
            FROM security_alerts
            WHERE severity = 'CRITICAL'
            ORDER BY id DESC
            LIMIT 5
            """
        ).fetchall()

    severity_counts = Counter()
    status_counts = Counter()
    detector_counts = Counter()
    daily_counts = Counter()

    risk_scores = []

    for row in rows:

        severity_counts[row["severity"]] += 1
        status_counts[row["status"]] += 1

        risk_scores.append(
            row["risk_score"]
        )

        day = row["timestamp"][:10]
        daily_counts[day] += 1

        try:
            detectors = json.loads(
                row["detectors_triggered"]
            )

            detector_counts.update(detectors)

        except (TypeError, ValueError):
            continue

    severity_distribution = {
        level: severity_counts.get(level, 0)
        for level in [
            "SAFE",
            "LOW",
            "MEDIUM",
            "HIGH",
            "CRITICAL",
        ]
    }

    status_distribution = {
        state: status_counts.get(state, 0)
        for state in [
            "OPEN",
            "ACKNOWLEDGED",
            "RESOLVED",
        ]
    }

    daily_trend = []

    for i in range(days):

        day = start_date + timedelta(days=i)
        day_string = day.isoformat()

        daily_trend.append({
            "date": day_string,
            "alerts": daily_counts.get(day_string, 0),
        })

    average_risk = (
        round(
            sum(risk_scores) / len(risk_scores),
            2,
        )
        if risk_scores else 0
    )

    return {
        "period_days": days,
        "all_time_alerts": all_time_total,
        "alerts_in_period": len(rows),
        "average_risk_score": average_risk,
        "severity_distribution": severity_distribution,
        "status_distribution": status_distribution,
        "detector_distribution": dict(detector_counts),
        "daily_trend": daily_trend,
        "recent_critical_alerts": [
            dict(row)
            for row in critical_rows
        ],
    }
