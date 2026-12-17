from datetime import datetime
security_logs =[]
import sqlite3
def init_database():
    conn = sqlite3.connect("nexora_security.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT,
            activity TEXT,
            status TEXT
        )
    """)

    conn.commit()
    conn.close()


init_database()
security_logs = []
def detect_threat(activity):
    activity = activity.lower()

    high_risk = [
        "malware",
        "ransomware",
        "data breach",
        "unauthorized access"
    ]

    medium_risk = [
        "failed login",
        "multiple login",
        "suspicious",
        "attack"
    ]

    for word in high_risk:
        if word in activity:
            return "HIGH"

    for word in medium_risk:
        if word in activity:
            return "MEDIUM"

    return "LOW"
def explain_threat(activity):
    level = detect_threat(activity)

    if level == "HIGH":
        return {
            "level": "HIGH",
            "reason": "A serious security threat indicator was detected.",
            "action": "Investigate immediately."
        }

    elif level == "MEDIUM":
        return {
            "level": "MEDIUM",
            "reason": "Suspicious activity detected.",
            "action": "Review login history."
        }

    else:
        return {
            "level": "LOW",
            "reason": "No configured suspicious keywords detected.",
            "action": "Continue routine monitoring."
        }
def record_activity(activity, status=None):
    if status is None:
        status = detect_threat(activity)

    log = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "activity": activity,
        "status": status
    }

    security_logs.append(log)

    conn = sqlite3.connect("nexora_security.db")
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO security_logs (time, activity, status) VALUES (?, ?, ?)",
        (log["time"], log["activity"], log["status"])
    )

    conn.commit()
    conn.close()

    return log

def get_security_logs():
    conn = sqlite3.connect("nexora_security.db")
    cursor = conn.cursor()

    cursor.execute(
        "SELECT time, activity, status FROM security_logs ORDER BY id"
    )

    rows = cursor.fetchall()
    conn.close()

    return [
        {
            "time": row[0],
            "activity": row[1],
            "status": row[2]
        }
        for row in rows
    ]


def get_security_status():
    logs = get_security_logs()

    low_count = sum(1 for log in logs if log["status"] == "LOW")
    medium_count = sum(1 for log in logs if log["status"] == "MEDIUM")
    high_count = sum(1 for log in logs if log["status"] == "HIGH")

    return {
        "system": "NEXORA AI Security Monitoring",
        "status": "ACTIVE",
        "total_events": len(logs),
        "low_threats": low_count,
        "medium_threats": medium_count,
        "high_threats": high_count
    }


if __name__ == "__main__":
    record_activity("NEXORA AI Started", "LOW")

    print(get_security_status())
    print(get_security_logs())