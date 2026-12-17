from flask import (
    Flask, render_template_string, request, jsonify,
    session, redirect, url_for
)
import requests
import os
import secrets
import sqlite3
import re
import smtplib
import ssl
from email.message import EmailMessage

from security import (
    record_activity,
    get_security_logs,
    get_security_status,
    explain_threat
)

from auth import (
    create_user,
    verify_user,
    admin_exists,
    get_connection
)

app = Flask(__name__)
app.secret_key = os.environ.get("NEXORA_SECRET_KEY") or secrets.token_hex(32)


# Prevent browsers from showing protected dashboard pages from cache
# after the user has logged out.
@app.after_request
def prevent_page_caching(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


# Protect all application pages and APIs.
# Only setup, login and logout are available without an active session.
@app.before_request
def require_login():
    if request.endpoint is None:
        return None

    public_endpoints = {"setup_admin", "login", "logout"}

    if request.endpoint in public_endpoints:
        return None

    if not session.get("user"):
        return redirect(url_for("login"))

    return None
# ==========================================
# NEXORA AI - ENTERPRISE AUTHENTICATION
# ==========================================

@app.route("/setup-admin", methods=["GET", "POST"])
def setup_admin():

    if admin_exists():
        return redirect(url_for("login"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if password != confirm_password:
            return "Passwords do not match. <a href='/setup-admin'>Go back</a>"

        success, message = create_user(username, password, "Admin")

        if success:
            return redirect(url_for("login"))

        return message + " <a href='/setup-admin'>Go back</a>"

    return render_template_string("""
    <html>
    <head>
        <title>NEXORA AI - Admin Setup</title>
        <style>
            body {
                background:#080d18;
                color:white;
                font-family:Arial;
                display:flex;
                justify-content:center;
                align-items:center;
                min-height:100vh;
                margin:0;
            }
            .box {
                background:#111b2e;
                border:1px solid #42d9ff;
                padding:30px;
                border-radius:14px;
                width:320px;
            }
            h2 { color:#42d9ff; }
            input,button {
                width:100%;
                padding:12px;
                margin:10px 0;
                box-sizing:border-box;
                border-radius:7px;
            }
            input { background:#080d18;color:white;border:1px solid #34445e; }
            button { background:#00e676;border:0;font-weight:bold;cursor:pointer; }
        </style>
    </head>
    <body>
        <div class="box">
            <h2>⬡ NEXORA AI</h2>
            <h3>First Admin Setup</h3>
            <form method="POST">
                <input name="username" placeholder="Create Admin Username" required>
                <input type="password" name="password" placeholder="Create Password (8+ characters)" required minlength="8">
                <input type="password" name="confirm_password" placeholder="Confirm Password" required>
                <button type="submit">CREATE ADMIN</button>
            </form>
        </div>
    </body>
    </html>
    """)


@app.route("/login", methods=["GET", "POST"])
def login():

    if session.get("user"):
        return redirect(url_for("home"))

    if not admin_exists():
        return redirect(url_for("setup_admin"))

    error = ""

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        user = verify_user(username, password)

        if user:
            # Never carry an earlier user's role/session into this login.
            session.clear()
            session["user"] = {
                "id": user.get("id"),
                "username": user.get("username"),
                "role": user.get("role")
            }
            session.permanent = True
            return redirect(url_for("home"))

        error = "Invalid username or password."

    return render_template_string("""
    <html>
    <head>
        <title>NEXORA AI - Login</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                background:#080d18;
                color:white;
                font-family:Arial;
                display:flex;
                justify-content:center;
                align-items:center;
                min-height:100vh;
                margin:0;
            }
            .box {
                background:#111b2e;
                border:1px solid #42d9ff;
                padding:30px;
                border-radius:14px;
                width:320px;
            }
            h2 { color:#42d9ff; }
            input,button {
                width:100%;
                padding:12px;
                margin:10px 0;
                box-sizing:border-box;
                border-radius:7px;
            }
            input { background:#080d18;color:white;border:1px solid #34445e; }
            button { background:#00e676;border:0;font-weight:bold;cursor:pointer; }
            .error { color:#ff5252; }
        </style>
    </head>
    <body>
        <div class="box">
            <h2>⬡ NEXORA AI</h2>
            <h3>Enterprise Login</h3>
            <p class="error">{{ error }}</p>
            <form method="POST">
                <input name="username" placeholder="Username" required>
                <input type="password" name="password" placeholder="Password" required>
                <button type="submit">LOGIN</button>
            </form>
        </div>
    </body>
    </html>
    """, error=error)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    # Remove the complete login session and send the user to Login.
    session.clear()
    response = redirect(url_for("login"))
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


# ==========================================
# NEXORA AI - ADMIN PAGES (SEPARATE ROUTES)
# ==========================================

def get_current_user_role():
    """Read the signed-in user's current role from the same DB used by auth.py."""
    current_user = session.get("user")

    if not isinstance(current_user, dict):
        return None

    username = str(current_user.get("username", "")).strip()
    if not username:
        return None

    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT role FROM users WHERE username = ?",
            (username,)
        )
        row = cursor.fetchone()
        if not row:
            return None

        # Works with both sqlite3.Row and ordinary tuple rows.
        try:
            role = row["role"]
        except (TypeError, IndexError):
            role = row[0]

        return str(role).strip()
    finally:
        conn.close()


def admin_only():
    return (get_current_user_role() or "").casefold() == "admin"


@app.route("/admin")
def admin_dashboard():
    if not admin_only():
        return "Access denied. Admin privileges are required.", 403

    return render_template_string("""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>NEXORA AI | Admin Dashboard</title>
        <style>
            * { box-sizing: border-box; font-family: Arial, sans-serif; }
            body { margin:0; padding:25px; background:#030b18; color:#eaf4ff; }
            .wrap { max-width:850px; margin:auto; }
            h1 { color:#39baff; margin-bottom:22px; }
            .panel { background:#081a2e; border:1px solid #123b5e;
                     border-radius:10px; padding:22px; margin-bottom:18px; }
            .panel a { display:block; color:#49bdff; text-decoration:none;
                       padding:15px; margin:8px 0; background:#0b2540;
                       border-radius:7px; }
            .panel a:hover { background:#123b5e; }
            .back { color:#49bdff; text-decoration:none; }
        </style>
    </head>
    <body><div class="wrap">
        <h1>⬡ NEXORA AI — ADMIN DASHBOARD</h1>
        <section class="panel">
            <h3>ADMINISTRATION</h3>
            <a href="/user-management">＋ Create User — Add a new user</a>
            <a href="/users">👥 User Management — View registered users</a>
        </section>
        <a class="back" href="/">← Back to Main Dashboard</a>
    </div></body></html>
    """)


@app.route("/user-management", methods=["GET", "POST"])
def create_user_page():
    if not admin_only():
        return "Access denied. Admin privileges are required.", 403

    message = ""
    message_type = "success"

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "Viewer")
        success, message = create_user(username, password, role)
        message_type = "success" if success else "error"

    return render_template_string("""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>NEXORA AI | Create User</title>
        <style>
            * { box-sizing:border-box; font-family:Arial,sans-serif; }
            body { margin:0; padding:25px; background:#030b18; color:#eaf4ff; }
            .wrap { max-width:600px; margin:35px auto; }
            h1 { color:#39baff; }
            .panel { margin-top:20px; padding:22px; background:#081a2e;
                     border:1px solid #123b5e; border-radius:10px; }
            input,select,button { width:100%; padding:12px; margin:8px 0;
                                  border-radius:6px; }
            input,select { background:#030b18; color:white; border:1px solid #294d6c; }
            button { background:#0879bd; color:white; border:0;
                     font-weight:bold; cursor:pointer; }
            a { color:#49bdff; text-decoration:none; }
            .success { color:#36e69a; }
            .error { color:#ff6978; }
        </style>
    </head>
    <body><div class="wrap">
        <h1>＋ CREATE USER</h1>
        <section class="panel">
            {% if message %}<p class="{{ message_type }}">{{ message }}</p>{% endif %}
            <form method="POST" action="/user-management">
                <input name="username" placeholder="Username" required>
                <input type="password" name="password"
                       placeholder="Password (minimum 8 characters)"
                       minlength="8" required>
                <select name="role" required>
                    <option value="Security Analyst">Security Analyst</option>
                    <option value="Viewer">Viewer</option>
                    <option value="Admin">Admin</option>
                </select>
                <button type="submit">CREATE USER</button>
            </form>
        </section>
        <p><a href="/admin">← Admin Dashboard</a> |
           <a href="/">Main Dashboard</a></p>
    </div></body></html>
    """, message=message, message_type=message_type)


@app.route("/users")
def user_management_page():
    if not admin_only():
        return "Access denied. Admin privileges are required.", 403

    conn = sqlite3.connect("nexora_auth.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, username, role, created_at FROM users ORDER BY id DESC"
    )
    users = cursor.fetchall()
    conn.close()

    return render_template_string("""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>NEXORA AI | User Management</title>
        <style>
            * { box-sizing:border-box; font-family:Arial,sans-serif; }
            body { margin:0; padding:25px; background:#030b18; color:#eaf4ff; }
            .wrap { max-width:950px; margin:auto; }
            h1 { color:#39baff; margin-bottom:20px; }
            .panel { background:#081a2e; border:1px solid #123b5e;
                     border-radius:10px; padding:20px; }
            .table-wrap { overflow-x:auto; }
            table { width:100%; border-collapse:collapse; min-width:450px; }
            th,td { text-align:left; padding:12px;
                    border-bottom:1px solid #17344f; font-size:13px; }
            th { color:#5dbdff; } td { color:#c0d7eb; }
            a { color:#49bdff; text-decoration:none; }
            .actions { margin:18px 0; }
            .actions a { display:inline-block; margin-right:15px; }
        </style>
    </head>
    <body><div class="wrap">
        <h1>👥 USER MANAGEMENT</h1>
        <div class="actions">
            <a href="/admin">← Admin Dashboard</a>
            <a href="/user-management">＋ Create User</a>
            <a href="/">Main Dashboard</a>
        </div>
        <section class="panel">
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr><th>ID</th><th>USERNAME</th><th>ROLE</th><th>CREATED</th></tr>
                    </thead>
                    <tbody>
                    {% for user in users %}
                        <tr>
                            <td>{{ user["id"] }}</td>
                            <td>{{ user["username"] }}</td>
                            <td>{{ user["role"] }}</td>
                            <td>{{ user["created_at"] }}</td>
                        </tr>
                    {% else %}
                        <tr><td colspan="4">No users found.</td></tr>
                    {% endfor %}
                    </tbody>
                </table>
            </div>
        </section>
    </div></body></html>
    """, users=users)


# ==========================================
# SECURITY API
# ==========================================

# Email notification cursor: initialized on first status request so old
# historical alerts are not emailed when the app starts.
_LAST_EMAIL_THREAT_SIGNATURE = None


def _notify_new_security_threat(logs):
    """Email only a newly observed HIGH/MEDIUM event; never replay old logs."""
    global _LAST_EMAIL_THREAT_SIGNATURE
    if not logs:
        return

    latest = logs[-1]
    signature = (
        str(latest.get("id", "")),
        str(latest.get("time", "")),
        str(latest.get("activity", "")),
        str(latest.get("status", "LOW")).upper()
    )

    # First poll establishes a baseline; no historical email burst.
    if _LAST_EMAIL_THREAT_SIGNATURE is None:
        _LAST_EMAIL_THREAT_SIGNATURE = signature
        return

    if signature == _LAST_EMAIL_THREAT_SIGNATURE:
        return

    # Advance cursor before sending to prevent repeated attempts on every poll.
    _LAST_EMAIL_THREAT_SIGNATURE = signature
    severity = signature[3]
    if severity not in {"HIGH", "MEDIUM"}:
        return

    activity = str(latest.get("activity", "Security event"))[:500]
    event_time = str(latest.get("time", "Unknown time"))[:100]
    subject = f"NEXORA AI - {severity} Security Alert"
    body = (
        f"A new {severity} security event was recorded by NEXORA AI.\n\n"
        f"Severity: {severity}\n"
        f"Time: {event_time}\n"
        f"Activity: {activity}\n\n"
        "This alert is based on the event recorded in NEXORA AI. "
        "Please sign in to the application to review the Security Center."
    )
    try:
        _send_nexora_email(subject, body)
        app.logger.info("NEXORA %s threat email sent.", severity)
    except Exception as exc:
        # Do not expose SMTP details or credentials in the UI/log message.
        app.logger.warning("NEXORA %s threat email could not be sent (%s).", severity, type(exc).__name__)


@app.route("/security-status")
def security_status():
    logs = get_security_logs() or []
    _notify_new_security_threat(logs)
    status = get_security_status() or {}

    explanation = {
        "level": "LOW",
        "action": "Continue routine monitoring.",
        "reason": "No security activity available."
    }

    if logs:
        # Always use the newest security event
        latest_log = logs[-1]

        activity = latest_log.get(
            "activity", "Unknown Activity"
        )

        analysis = explain_threat(activity)

        if isinstance(analysis, dict):
            explanation = dict(analysis)

        explanation["level"] = str(
            latest_log.get("status", "LOW")
        ).upper()

        explanation["reason"] = explanation.get(
            "reason", activity
        )

    return jsonify({
        "status": status,
        "logs": logs,
        "explanation": explanation
    })


# ==========================================
# AI SECURITY REPORT GENERATOR API
# ==========================================
@app.route("/generate-ai-security-report", methods=["POST"])
def generate_ai_security_report():
    all_logs = get_security_logs() or []
    date_filters = request.get_json(silent=True) or {}
    from_date = str(date_filters.get("from", ""))[:10]
    to_date = str(date_filters.get("to", ""))[:10]
    logs = [
        item for item in all_logs
        if (not from_date or str(item.get("time", ""))[:10] >= from_date)
        and (not to_date or str(item.get("time", ""))[:10] <= to_date)
    ]

    if not logs:
        return jsonify({"report": "No security events are available for the selected date range."}), 400

    low = sum(1 for item in logs if str(item.get("status", "LOW")).upper() == "LOW")
    medium = sum(1 for item in logs if str(item.get("status", "LOW")).upper() == "MEDIUM")
    high = sum(1 for item in logs if str(item.get("status", "LOW")).upper() == "HIGH")

    # Send only a bounded, summarized set of security log fields to the local model.
    recent_logs = [
        {
            "time": str(item.get("time", "N/A"))[:40],
            "activity": str(item.get("activity", "Unknown Activity"))[:240],
            "status": str(item.get("status", "LOW")).upper()[:10]
        }
        for item in logs[-100:]
    ]

    prompt = (
        "Create a clear enterprise security report for NEXORA AI using only the "
        "provided security log data. Do not claim that a vulnerability scan or "
        "remediation was performed. Include: Executive Summary, Threat Counts, "
        "Notable Events, Risk Assessment, and Recommended Next Steps. Clearly "
        "state that findings are based only on recorded events. Avoid inventing "
        "facts.\n\n"
        f"Total recorded events: {len(logs)}\n"
        f"LOW: {low}, MEDIUM: {medium}, HIGH: {high}\n"
        f"Recent recorded events (maximum 100): {recent_logs}"
    )

    try:
        response = requests.post(
            "http://localhost:11434/api/chat",
            json={
                "model": "qwen2.5:3b",
                "messages": [
                    {
                        "role": "system",
                        "content": "You are NEXORA AI, an enterprise security reporting assistant. Be accurate, concise, and professional."
                    },
                    {"role": "user", "content": prompt}
                ],
                "stream": False
            },
            timeout=120
        )
        response.raise_for_status()
        report_text = response.json().get("message", {}).get("content", "").strip()
        if not report_text:
            raise ValueError("The AI model returned an empty report.")
        return jsonify({"report": report_text, "total": len(logs), "low": low, "medium": medium, "high": high})
    except (requests.exceptions.RequestException, ValueError, KeyError) as error:
        return jsonify({"error": "AI report generation failed: " + str(error)}), 500


# ==========================================
# AI CHAT API
# ==========================================

@app.route("/chat", methods=["POST"])
def chat():
    data = request.get_json(silent=True) or {}
    message = data.get("message", "").strip()

    if not message:
        return jsonify({"reply": "Please enter a message."}), 400

    try:
        response = requests.post(
            "http://localhost:11434/api/chat",
            json={
                "model": "qwen2.5:3b",
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are NEXORA AI, an advanced Enterprise "
                            "Intelligence Assistant. Never introduce "
                            "yourself as Qwen."
                        )
                    },
                    {"role": "user", "content": message}
                ],
                "stream": False
            },
            timeout=120
        )

        response.raise_for_status()
        answer = response.json()["message"]["content"]

        return jsonify({"reply": answer})

    except requests.exceptions.RequestException as error:
        return jsonify({
            "reply": "AI connection error: " + str(error)
        }), 500


# ==========================================
# THREAT MONITORING PAGE
# ==========================================

@app.route("/threat-monitoring")
def threat_monitoring():

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>

<title>NEXORA AI - Threat Monitoring</title>
<meta name="viewport" content="width=device-width, initial-scale=1">

<style>

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    padding: 20px;
    background: #080d18;
    color: #e8eefc;
    font-family: Arial, sans-serif;
}

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 25px;
}

.header h1 {
    color: #42d9ff;
    margin: 0;
}

.back {
    color: #42d9ff;
    text-decoration: none;
    border: 1px solid #42d9ff;
    padding: 10px 15px;
    border-radius: 8px;
}

.stats {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 15px;
    margin-bottom: 20px;
}

.stat {
    background: #111b2e;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #263954;
}

.stat h3 {
    color: #9aabc7;
    font-size: 14px;
}

.stat h2 {
    font-size: 30px;
    margin-bottom: 0;
}

.low {
    color: #00e676 !important;
}

.medium {
    color: #ffd54f !important;
}

.high {
    color: #ff3030 !important;
}

.panel {
    background: #111b2e;
    border: 1px solid #263954;
    padding: 18px;
    border-radius: 12px;
    margin-bottom: 18px;
}

.panel h3 {
    color: #42d9ff;
}

.monitor-status {
    background: #102c20;
    border: 1px solid #00e676;
    padding: 15px;
    border-radius: 8px;
    color: #00e676;
    font-weight: bold;
}

.table-wrap {
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 500px;
}

th, td {
    padding: 13px;
    text-align: left;
    border-bottom: 1px solid #263954;
}

th {
    color: #42d9ff;
}

.note {
    color: #91a3bf;
    font-size: 13px;
}

/* LATEST THREAT ANALYSIS */

.analysis-card {
    background: linear-gradient(145deg, #071b32, #020b18);
    border: 1px solid #00e676;
    border-left: 5px solid #00e676;
    border-radius: 10px;
    padding: 20px;
    margin-top: 12px;
    line-height: 1.8;
    overflow-wrap: anywhere;
    transition: all 0.3s ease;
}

.analysis-low {
    background: rgba(0, 230, 118, 0.09);
    border: 1px solid #00e676;
    border-left: 5px solid #00e676;
    box-shadow: 0 0 15px rgba(0, 230, 118, 0.15);
}

.analysis-medium {
    background: rgba(255, 213, 79, 0.09);
    border: 1px solid #ffd54f;
    border-left: 5px solid #ffd54f;
    box-shadow: 0 0 15px rgba(255, 213, 79, 0.18);
}

.analysis-high {
    background: rgba(255, 48, 48, 0.09);
    border: 1px solid #ff3030;
    border-left: 5px solid #ff3030;
    box-shadow: 0 0 15px rgba(255, 48, 48, 0.2);
}

.analysis-level {
    font-size: 17px;
    font-weight: bold;
    margin-bottom: 15px;
}

.analysis-label {
    color: #42d9ff;
    font-weight: bold;
    margin-top: 12px;
    margin-bottom: 5px;
    font-size: 12px;
    letter-spacing: 1px;
}

.analysis-value {
    color: #e8eefc;
    font-size: 13px;
}

.log-item {
    background: #0b1729;
    border: 1px solid #263954;
    border-radius: 8px;
    padding: 13px;
    margin-top: 10px;
    font-size: 13px;
    overflow-wrap: anywhere;
}

/* SIREN CONTROL */

.siren-controls {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 12px;
}

.siren-controls button,
.alarm-buttons button {
    padding: 12px 18px;
    border: none;
    border-radius: 8px;
    font-weight: bold;
    cursor: pointer;
}

.enable-btn {
    background: #00e676;
    color: #001b0c;
}

.stop-btn {
    background: #ff3030;
    color: white;
}

/* HIGH THREAT ALERT */

.alarm-panel {
    display: none;
    background: #300606;
    border: 2px solid #ff3030;
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 20px;
    text-align: center;
    animation: alarmPulse 1s infinite;
}

.alarm-panel h2 {
    color: #ff3030;
}

.alarm-panel p {
    color: #ffffff;
}

.alarm-buttons {
    display: flex;
    gap: 10px;
    justify-content: center;
    flex-wrap: wrap;
}

@keyframes alarmPulse {
    50% {
        box-shadow: 0 0 22px #ff3030;
    }
}

@media(max-width:600px) {

    body {
        padding: 12px;
    }

    .stats {
        grid-template-columns: 1fr;
    }

}

</style>
</head>

<body>

<div class="header">

    <h1>🔴 THREAT MONITORING</h1>

    <a href="/" class="back">← Dashboard</a>

</div>


<div class="stats">

    <div class="stat">
        <h3>LOW THREATS</h3>
        <h2 class="low" id="lowCount">0</h2>
    </div>

    <div class="stat">
        <h3>MEDIUM THREATS</h3>
        <h2 class="medium" id="mediumCount">0</h2>
    </div>

    <div class="stat">
        <h3>HIGH THREATS</h3>
        <h2 class="high" id="highCount">0</h2>
    </div>

</div>


<div class="panel">

    <h3>⌁ Live Monitoring Status</h3>

    <div class="monitor-status" id="monitorStatus">
        ● CONNECTING TO SECURITY MONITOR...
    </div>

    <p class="note">
        Monitoring security events recorded by NEXORA AI.
    </p>

</div>


<!-- SIREN CONTROL -->

<div class="panel">

    <h3>🔊 NEXORA AI SIREN CONTROL</h3>

    <div class="siren-controls">

        <button class="enable-btn" onclick="enableSiren()">
            🔊 ENABLE SIREN
        </button>

        <button class="stop-btn" onclick="stopAlarm()">
            🛑 STOP ALARM
        </button>

    </div>

    <p class="note">
        Enable siren to receive automatic sound alerts.
    </p>

</div>


<!-- HIGH THREAT SIREN ALERT -->

<div class="alarm-panel" id="alarmPanel">

    <h2>🚨 HIGH THREAT DETECTED!</h2>

    <p>
        Critical security activity detected.
        Immediate attention required!
    </p>

    <div class="alarm-buttons">

        <button class="enable-btn" onclick="enableSiren()">
            🔊 ENABLE SIREN
        </button>

        <button class="stop-btn" onclick="stopAlarm()">
            🛑 STOP ALARM
        </button>

    </div>

</div>


<div class="panel">

    <h3>🔴 Live Threat Activity</h3>

    <div class="table-wrap">

        <table>

            <thead>
                <tr>
                    <th>Activity</th>
                    <th>Time</th>
                    <th>Threat Level</th>
                </tr>
            </thead>

            <tbody id="threatTable">

                <tr>
                    <td colspan="3">Loading threat data...</td>
                </tr>

            </tbody>

        </table>

    </div>

    <p class="note" id="lastUpdated">
        Waiting for monitoring data...
    </p>

</div>


<div class="panel">

    <h3>✦ Latest Threat Analysis</h3>

    <div id="threatExplanation" class="analysis-card">
        Waiting for AI security analysis...
    </div>

</div>


<script>

// ==================================
// HTML SECURITY
// ==================================

function escapeHTML(value) {

    return String(value ?? "").replace(/[&<>"']/g, function(char) {

        return {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        }[char];

    });

}


// ==================================
// NEXORA AI SIREN SYSTEM
// ==================================

let audioContext = null;
let sirenOscillator = null;
let sirenGain = null;
let sirenTimer = null;

let soundEnabled = false;
let alarmActive = false;

let initialLoad = true;
let seenEventKeys = new Set();


function eventKey(log) {

    return String(
        log.id ||
        (
            (log.time || "") + "|" +
            (log.activity || "") + "|" +
            (log.status || "")
        )
    );

}


// ENABLE SIREN - IMMEDIATE SOUND

async function enableSiren() {

    try {

        const AudioContextClass =
            window.AudioContext || window.webkitAudioContext;

        if (!AudioContextClass) {
            alert("Audio is not supported by this browser.");
            return;
        }

        if (!audioContext) {
            audioContext = new AudioContextClass();
        }

        await audioContext.resume();

        soundEnabled = true;
        alarmActive = true;

        startSiren();

        document.getElementById("alarmPanel").style.display = "block";

    } catch (error) {

        alert("Siren Error: " + error.message);

        console.error(error);

    }

}


// START SIREN SOUND

function startSiren() {

    if (
        !soundEnabled ||
        !audioContext ||
        !alarmActive ||
        sirenOscillator
    ) {
        return;
    }

    sirenOscillator = audioContext.createOscillator();

    sirenGain = audioContext.createGain();

    sirenOscillator.type = "sawtooth";

    sirenOscillator.frequency.value = 880;

    sirenGain.gain.value = 0.15;

    sirenOscillator.connect(sirenGain);

    sirenGain.connect(audioContext.destination);

    sirenOscillator.start();

    let highTone = true;

    sirenTimer = setInterval(() => {

        if (!sirenOscillator || !audioContext) {
            return;
        }

        highTone = !highTone;

        sirenOscillator.frequency.setValueAtTime(
            highTone ? 880 : 660,
            audioContext.currentTime
        );

    }, 400);

}


// STOP ALARM

function stopAlarm() {

    alarmActive = false;

    if (sirenTimer) {

        clearInterval(sirenTimer);

        sirenTimer = null;

    }

    if (sirenOscillator) {

        try {
            sirenOscillator.stop();
        } catch (error) {}

        sirenOscillator.disconnect();

        sirenOscillator = null;

    }

    if (sirenGain) {

        sirenGain.disconnect();

        sirenGain = null;

    }

}


// AUTOMATIC HIGH THREAT ALERT

function triggerHighAlert() {

    document.getElementById("alarmPanel").style.display = "block";

    if (soundEnabled) {

        alarmActive = true;

        startSiren();

    }

}


// ==================================
// LOAD SECURITY DATA
// ==================================

async function loadThreats() {

    try {

        const response = await fetch("/security-status", {
            cache: "no-store"
        });

        if (!response.ok) {

            throw new Error("Security API unavailable");

        }

        const data = await response.json();

        const logs = Array.isArray(data.logs) ? data.logs : [];

        const statusData = data.status || {};


        // ==================================
        // DETECT NEW HIGH THREAT EVENTS
        // ==================================

        let newHighThreat = false;

        if (initialLoad) {

            logs.forEach(log => {

                seenEventKeys.add(eventKey(log));

            });

            initialLoad = false;

        } else {

            logs.forEach(log => {

                const key = eventKey(log);

                if (!seenEventKeys.has(key)) {

                    seenEventKeys.add(key);

                    if (
                        String(log.status || "").toUpperCase() === "HIGH"
                    ) {

                        newHighThreat = true;

                    }

                }

            });

        }

        if (newHighThreat) {

            triggerHighAlert();

        }


        // ==================================
        // THREAT COUNTS
        // ==================================

        let low = 0;
        let medium = 0;
        let high = 0;

        logs.forEach(log => {

            const level = String(
                log.status || "LOW"
            ).toUpperCase();

            if (level === "LOW") {

                low++;

            } else if (level === "MEDIUM") {

                medium++;

            } else if (level === "HIGH") {

                high++;

            }

        });

        document.getElementById("lowCount").innerText =
            statusData.low_threats ?? low;

        document.getElementById("mediumCount").innerText =
            statusData.medium_threats ?? medium;

        document.getElementById("highCount").innerText =
            statusData.high_threats ?? high;


        // ==================================
        // LIVE THREAT ACTIVITY TABLE
        // ==================================

        const table = document.getElementById("threatTable");

        table.innerHTML = "";

        if (logs.length === 0) {

            table.innerHTML =
                '<tr><td colspan="3">No threats recorded.</td></tr>';

        } else {

            logs.slice().reverse().forEach(log => {

                const row = document.createElement("tr");

                const activity = document.createElement("td");

                activity.textContent =
                    log.activity || "Unknown activity";

                const time = document.createElement("td");

                time.textContent =
                    log.time || "N/A";

                const threat = document.createElement("td");

                const level = String(
                    log.status || "LOW"
                ).toUpperCase();

                threat.textContent = level;

                if (["LOW", "MEDIUM", "HIGH"].includes(level)) {

                    threat.className = level.toLowerCase();

                }

                row.appendChild(activity);

                row.appendChild(time);

                row.appendChild(threat);

                table.appendChild(row);

            });

        }


        // ==================================
        // LIVE MONITORING STATUS
        // ==================================

        const monitorStatus =
            document.getElementById("monitorStatus");

        if (high > 0) {

            monitorStatus.innerText =
                "● HIGH THREAT ACTIVITY DETECTED";

            monitorStatus.style.color = "#ff3030";

            monitorStatus.style.borderColor = "#ff3030";

            monitorStatus.style.background = "#260707";

        } else if (medium > 0) {

            monitorStatus.innerText =
                "● MEDIUM THREAT ACTIVITY DETECTED";

            monitorStatus.style.color = "#ffd54f";

            monitorStatus.style.borderColor = "#ffd54f";

            monitorStatus.style.background = "#29220c";

        } else {

            monitorStatus.innerText =
                "● MONITORING ACTIVE - NO HIGH THREATS RECORDED";

            monitorStatus.style.color = "#00e676";

            monitorStatus.style.borderColor = "#00e676";

            monitorStatus.style.background = "#102c20";

        }


        // ==================================
        // LATEST THREAT ANALYSIS
        // ==================================

        const explanationBox =
            document.getElementById("threatExplanation");

        const explanation = data.explanation || {};

        let level = "LOW";

        let action = "Continue routine monitoring.";

        let reason = "No additional details available.";


        if (logs.length > 0) {

            const latestLog = logs[logs.length - 1];

            level = String(
                latestLog.status || "LOW"
            ).toUpperCase();

        } else {

            level = String(
                explanation.level || "LOW"
            ).toUpperCase();

        }


        action = explanation.action ||
            "Continue routine monitoring.";

        reason = explanation.reason ||
            "No additional details available.";


        if (!["LOW", "MEDIUM", "HIGH"].includes(level)) {

            level = "LOW";

        }


        const colors = {

            LOW: "#00e676",

            MEDIUM: "#ffd54f",

            HIGH: "#ff3030"

        };

        const color = colors[level];


        explanationBox.className =
            "analysis-card analysis-" + level.toLowerCase();


        explanationBox.innerHTML = `

            <div class="analysis-level" style="color:${color}">
                ● ${escapeHTML(level)} THREAT
            </div>

            <div class="analysis-label">
                ACTION
            </div>

            <div class="analysis-value">
                ${escapeHTML(action)}
            </div>

            <div class="analysis-label">
                REASON
            </div>

            <div class="analysis-value">
                ${escapeHTML(reason)}
            </div>

        `;


        // ==================================
        // LAST UPDATED TIME
        // ==================================

        document.getElementById("lastUpdated").innerText =
            "Last updated: " + new Date().toLocaleTimeString();


    } catch (error) {

        document.getElementById("monitorStatus").innerText =
            "● SECURITY CONNECTION ERROR";

        document.getElementById("monitorStatus").style.color =
            "#ff3030";

        document.getElementById("monitorStatus").style.borderColor =
            "#ff3030";

        document.getElementById("monitorStatus").style.background =
            "#260707";

        document.getElementById("lastUpdated").innerText =
            "Unable to load monitoring data.";

        console.error("Threat Monitoring Error:", error);

    }

}


// ==================================
// AUTOMATIC REFRESH EVERY 5 SECONDS
// ==================================

loadThreats();

setInterval(loadThreats, 5000);

</script>

</body>
</html>
""")
# ==========================================
# NEXORA AI - ANALYTICS DASHBOARD
# ==========================================

@app.route("/analytics")
def analytics():

    return render_template_string("""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NEXORA AI | Analytics Dashboard</title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: #020711; color: #eaf5ff; font-family: Arial, sans-serif; padding: 22px; }
.container { max-width: 1250px; margin: auto; }
.header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 25px; border-bottom: 1px solid #07518a; padding-bottom: 18px; }
.header h1 { color: #00d9ff; font-size: 25px; }
.back { color: white; background: #082c50; border: 1px solid #008cff; padding: 11px 16px; border-radius: 8px; text-decoration: none; }
.filters { display: flex; align-items: center; flex-wrap: wrap; gap: 9px; margin-bottom: 18px; }
.filters strong { color: #91b8d8; font-size: 13px; margin-right: 5px; }
.filter-btn { background: #071b30; color: #b9d8f2; border: 1px solid #17466b; border-radius: 7px; padding: 9px 14px; cursor: pointer; }
.filter-btn.active, .filter-btn:hover { background: #063b60; border-color: #00cfff; color: #fff; }
.cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 20px; }
.card { background: linear-gradient(145deg, #071b30, #020a17); border: 1px solid #17466b; border-radius: 12px; padding: 19px; }
.card p { color: #91b8d8; font-size: 13px; }
.card h2 { font-size: 30px; margin-top: 12px; }
.low { color: #00e676; } .medium { color: #ffd54f; } .high { color: #ff3030; } .total { color: #42d9ff; }
.grid { display: grid; grid-template-columns: 1.5fr 1fr; gap: 18px; }
.panel { background: linear-gradient(145deg, #071a30, #020b18); border: 1px solid #07518a; border-radius: 13px; padding: 19px; margin-bottom: 18px; min-width: 0; }
.panel h3 { color: #42d9ff; font-size: 16px; margin-bottom: 18px; }
canvas { width: 100%; height: 260px; display: block; }
.distribution { display: flex; align-items: center; justify-content: center; gap: 25px; flex-wrap: wrap; min-height: 240px; }
.donut { width: 170px; height: 170px; border-radius: 50%; background: conic-gradient(#00e676 0deg 120deg, #ffd54f 120deg 240deg, #ff3030 240deg 360deg); display: flex; align-items: center; justify-content: center; }
.donut-inner { width: 105px; height: 105px; border-radius: 50%; background: #071426; display: flex; flex-direction: column; align-items: center; justify-content: center; }
.donut-inner strong { font-size: 23px; color: white; }
.donut-inner span { color: #91b8d8; font-size: 11px; }
.legend p { margin: 12px 0; font-size: 13px; }
.dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 8px; }
.activity-item { background: #0b1729; border: 1px solid #183754; padding: 12px; border-radius: 8px; margin-bottom: 9px; font-size: 13px; overflow-wrap: anywhere; }
.table-wrap { overflow-x: auto; }
table { width: 100%; min-width: 500px; border-collapse: collapse; }
th, td { padding: 12px; text-align: left; border-bottom: 1px solid #183754; font-size: 13px; }
th { color: #42d9ff; }
.note { color: #91a3bf; font-size: 12px; margin-top: 12px; }
.analysis-box { background: #0b1729; border: 1px solid #183754; border-left: 4px solid #00e676; border-radius: 8px; padding: 14px; line-height: 1.6; font-size: 13px; }
.analysis-box strong { color: #42d9ff; }
.live-strip { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px; background:#071b30; border:1px solid #07518a; border-radius:10px; padding:13px 16px; margin:0 0 18px; }
.live-label { color:#00e676; font-size:13px; font-weight:bold; letter-spacing:.4px; }
.score-wrap { display:flex; align-items:center; gap:18px; flex-wrap:wrap; }
.score-number { font-size:36px; font-weight:bold; color:#00e676; }
.score-meter { width:180px; height:9px; border-radius:20px; background:#183754; overflow:hidden; }
.score-fill { height:100%; width:100%; background:#00e676; transition:width .3s ease; }
.score-note { color:#91b8d8; font-size:12px; line-height:1.5; }
.daily-list { display:grid; grid-template-columns:repeat(7, minmax(0,1fr)); gap:9px; }
.day-box { background:#0b1729; border:1px solid #183754; border-radius:8px; padding:11px 8px; text-align:center; }
.day-box strong { display:block; color:#42d9ff; font-size:12px; margin-bottom:8px; }
.day-box span { display:block; font-size:12px; margin:4px 0; }
@media(max-width:800px) { .daily-list { grid-template-columns:repeat(4, minmax(0,1fr)); } }
@media(max-width:450px) { .daily-list { grid-template-columns:repeat(2, minmax(0,1fr)); } }
@media(max-width:800px) { .cards { grid-template-columns: repeat(2, 1fr); } .grid { grid-template-columns: 1fr; } }
@media(max-width:450px) { body { padding: 12px; } .cards { gap: 9px; } .card { padding: 13px; } .card h2 { font-size: 24px; } }
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>📊 NEXORA AI ANALYTICS</h1>
        <a href="/" class="back">← Dashboard</a>
    </div>

    <div class="filters">
        <strong>TIME RANGE:</strong>
        <button class="filter-btn active" data-range="all">All Time</button>
        <button class="filter-btn" data-range="1">Last 1 Hour</button>
        <button class="filter-btn" data-range="6">Last 6 Hours</button>
        <button class="filter-btn" data-range="24">Last 24 Hours</button>
        <button class="filter-btn" data-range="168">Last 7 Days</button>
        <button class="filter-btn" data-range="720">Last 30 Days</button>
    </div>

    <div class="cards">
        <div class="card"><p>TOTAL SECURITY EVENTS</p><h2 class="total" id="totalCount">0</h2></div>
        <div class="card"><p>LOW THREATS</p><h2 class="low" id="lowCount">0</h2></div>
        <div class="card"><p>MEDIUM THREATS</p><h2 class="medium" id="mediumCount">0</h2></div>
        <div class="card"><p>HIGH THREATS</p><h2 class="high" id="highCount">0</h2></div>
    </div>

    <div class="live-strip">
        <span class="live-label">● LIVE SECURITY ANALYTICS · AUTO-REFRESH EVERY 5 SECONDS</span>
        <span class="note" id="liveEventStatus">Waiting for security data...</span>
    </div>

    <div class="panel">
        <h3>🛡️ Security Posture Score</h3>
        <div class="score-wrap">
            <div class="score-number" id="securityScore">100%</div>
            <div style="flex:1; min-width:180px">
                <div class="score-meter"><div class="score-fill" id="securityScoreFill"></div></div>
                <p class="score-note" id="securityScoreNote">Activity-based indicator calculated from the selected time range. It is not a full system vulnerability scan.</p>
            </div>
        </div>
    </div>

    <div class="panel">
        <h3>📅 Date-wise Security Analysis · Last 7 Days</h3>
        <div class="daily-list" id="dailyAnalysis"><div class="day-box">Loading...</div></div>
        <p class="note">Daily LOW / MEDIUM / HIGH event counts from recorded Security Logs.</p>
    </div>

    <div class="grid">
        <div class="panel">
            <h3>📈 Threat Trends - Selected Time Range</h3>
            <canvas id="trendChart"></canvas>
            <p class="note">Cumulative LOW, MEDIUM and HIGH event counts in the selected period.</p>
        </div>
        <div class="panel">
            <h3>◉ Threat Distribution</h3>
            <div class="distribution">
                <div class="donut" id="donut"><div class="donut-inner"><strong id="donutTotal">0</strong><span>EVENTS</span></div></div>
                <div class="legend">
                    <p><span class="dot" style="background:#00e676"></span>LOW: <b id="legendLow">0</b></p>
                    <p><span class="dot" style="background:#ffd54f"></span>MEDIUM: <b id="legendMedium">0</b></p>
                    <p><span class="dot" style="background:#ff3030"></span>HIGH: <b id="legendHigh">0</b></p>
                </div>
            </div>
        </div>
    </div>

    <div class="grid">
        <div class="panel">
            <h3>⚡ Recent Threat Activity</h3>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Activity</th><th>Time</th><th>Level</th></tr></thead>
                    <tbody id="activityTable"><tr><td colspan="3">Loading...</td></tr></tbody>
                </table>
            </div>
        </div>
        <div class="panel">
            <h3>🔍 Most Frequent Threat Activities</h3>
            <div id="topActivities">Loading activity data...</div>
            <p class="note">Based on recorded security activity descriptions in the selected period.</p>
        </div>
    </div>

    <div class="panel">
        <h3>🛡️ Security Analysis</h3>
        <div class="analysis-box" id="securityAnalysis">Waiting for security analysis...</div>
    </div>
    <p class="note" id="updated">Connecting to NEXORA AI Security API...</p>
</div>

<script>
let allLogs = [];
let latestExplanation = {};
let selectedRange = "all";

function parseLogTime(value) {
    if (!value) return null;
    const parsed = new Date(String(value).replace(" ", "T"));
    return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function getFilteredLogs() {
    if (selectedRange === "all") return allLogs;
    const hours = Number(selectedRange);
    const cutoff = Date.now() - hours * 60 * 60 * 1000;
    return allLogs.filter(log => {
        const date = parseLogTime(log.time);
        return date && date.getTime() >= cutoff;
    });
}

function drawTrend(logs) {
    const canvas = document.getElementById("trendChart");
    const ctx = canvas.getContext("2d");
    const width = Math.max(canvas.clientWidth, 280);
    const height = 260;
    const ratio = window.devicePixelRatio || 1;
    canvas.width = width * ratio;
    canvas.height = height * ratio;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const recent = logs.slice(-30);
    const series = { LOW: [], MEDIUM: [], HIGH: [] };
    const totals = { LOW: 0, MEDIUM: 0, HIGH: 0 };

    recent.forEach(log => {
        const level = String(log.status || "LOW").toUpperCase();
        if (Object.prototype.hasOwnProperty.call(totals, level)) totals[level]++;
        Object.keys(totals).forEach(key => series[key].push(totals[key]));
    });

    const maxValue = Math.max(1, ...Object.values(totals));
    const left = 32, right = width - 15, top = 20, bottom = 220;
    ctx.strokeStyle = "#24415e";
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
        const y = top + (bottom - top) * i / 4;
        ctx.beginPath(); ctx.moveTo(left, y); ctx.lineTo(right, y); ctx.stroke();
    }

    function drawLine(values, color) {
        if (!values.length) return;
        ctx.beginPath(); ctx.strokeStyle = color; ctx.lineWidth = 2.5;
        values.forEach((value, index) => {
            const x = recent.length <= 1 ? (left + right) / 2 : left + (right - left) * index / (recent.length - 1);
            const y = bottom - (value / maxValue) * (bottom - top);
            if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.stroke();
    }
    drawLine(series.LOW, "#00e676");
    drawLine(series.MEDIUM, "#ffd54f");
    drawLine(series.HIGH, "#ff3030");
    ctx.font = "11px Arial";
    ctx.fillStyle = "#00e676"; ctx.fillText("LOW", left, 250);
    ctx.fillStyle = "#ffd54f"; ctx.fillText("MEDIUM", left + 55, 250);
    ctx.fillStyle = "#ff3030"; ctx.fillText("HIGH", left + 135, 250);
}

function renderAnalysis(logs, counts) {
    const box = document.getElementById("securityAnalysis");
    const latest = logs.length ? logs[logs.length - 1] : null;
    const level = latest ? String(latest.status || "LOW").toUpperCase() : "LOW";
    const highCount = counts.HIGH;
    const mediumCount = counts.MEDIUM;
    let message = "No security events are recorded in this time range. Continue routine monitoring.";
    if (logs.length) {
        if (highCount > 0) {
            message = "HIGH priority activity found in this time range. Review the HIGH events immediately and verify whether the activity was authorized.";
        } else if (mediumCount > 0) {
            message = "MEDIUM priority activity found. Review repeated or suspicious events and continue monitoring for escalation.";
        } else {
            message = "Only LOW priority activity is recorded in this time range. Continue routine monitoring.";
        }
    }
    const reason = latestExplanation.reason || (latest ? latest.activity : "No recent event available.");
    const action = latestExplanation.action || "Continue routine monitoring.";
    const color = level === "HIGH" ? "#ff3030" : level === "MEDIUM" ? "#ffd54f" : "#00e676";
    box.style.borderLeftColor = color;
    box.innerHTML = "";
    const summary = document.createElement("p");
    summary.textContent = message;
    const latestLine = document.createElement("p");
    latestLine.style.marginTop = "8px";
    latestLine.textContent = "Latest event level: " + level + " | " + reason;
    const actionLine = document.createElement("p");
    actionLine.style.marginTop = "8px";
    actionLine.textContent = "Recommended action: " + action;
    box.append(summary, latestLine, actionLine);
}

function renderLiveAnalytics(logs, counts) {
    const total = logs.length;
    const score = Math.max(0, Math.min(100, 100 - (counts.HIGH * 15) - (counts.MEDIUM * 5)));
    const scoreEl = document.getElementById("securityScore");
    const fillEl = document.getElementById("securityScoreFill");
    const noteEl = document.getElementById("securityScoreNote");
    scoreEl.textContent = score + "%";
    fillEl.style.width = score + "%";
    const scoreColor = score >= 80 ? "#00e676" : score >= 50 ? "#ffd54f" : "#ff3030";
    scoreEl.style.color = scoreColor;
    fillEl.style.background = scoreColor;
    noteEl.textContent = total
        ? "Activity-based indicator for the selected range: " + counts.HIGH + " HIGH and " + counts.MEDIUM + " MEDIUM event(s). This is not a full system vulnerability scan."
        : "No recorded events in this time range. This activity-based indicator is not a full system vulnerability scan.";
    document.getElementById("liveEventStatus").textContent = total + " event(s) in selected range · " + new Date().toLocaleTimeString();

    const daily = {};
    const today = new Date();
    for (let i = 6; i >= 0; i--) {
        const date = new Date(today);
        date.setDate(today.getDate() - i);
        const key = date.getFullYear() + "-" + String(date.getMonth()+1).padStart(2,"0") + "-" + String(date.getDate()).padStart(2,"0");
        daily[key] = { LOW:0, MEDIUM:0, HIGH:0, label:date.toLocaleDateString(undefined,{weekday:"short",day:"numeric"}) };
    }
    allLogs.forEach(log => {
        const date = parseLogTime(log.time);
        if (!date) return;
        const key = date.getFullYear() + "-" + String(date.getMonth()+1).padStart(2,"0") + "-" + String(date.getDate()).padStart(2,"0");
        const level = String(log.status || "LOW").toUpperCase();
        if (daily[key] && Object.prototype.hasOwnProperty.call(daily[key], level)) daily[key][level]++;
    });
    const dailyEl = document.getElementById("dailyAnalysis");
    dailyEl.innerHTML = "";
    Object.values(daily).forEach(day => {
        const item = document.createElement("div");
        item.className = "day-box";
        const label = document.createElement("strong"); label.textContent = day.label;
        const low = document.createElement("span"); low.className = "low"; low.textContent = "LOW " + day.LOW;
        const medium = document.createElement("span"); medium.className = "medium"; medium.textContent = "MED " + day.MEDIUM;
        const high = document.createElement("span"); high.className = "high"; high.textContent = "HIGH " + day.HIGH;
        item.append(label, low, medium, high); dailyEl.appendChild(item);
    });
}

function renderAnalytics() {
    const logs = getFilteredLogs();
    const counts = { LOW: 0, MEDIUM: 0, HIGH: 0 };
    logs.forEach(log => {
        const level = String(log.status || "LOW").toUpperCase();
        if (Object.prototype.hasOwnProperty.call(counts, level)) counts[level]++;
    });
    const total = logs.length;
    document.getElementById("totalCount").innerText = total;
    document.getElementById("lowCount").innerText = counts.LOW;
    document.getElementById("mediumCount").innerText = counts.MEDIUM;
    document.getElementById("highCount").innerText = counts.HIGH;
    document.getElementById("donutTotal").innerText = total;
    document.getElementById("legendLow").innerText = counts.LOW;
    document.getElementById("legendMedium").innerText = counts.MEDIUM;
    document.getElementById("legendHigh").innerText = counts.HIGH;

    const lowDeg = total ? counts.LOW / total * 360 : 0;
    const mediumDeg = total ? counts.MEDIUM / total * 360 : 0;
    const highDeg = total ? counts.HIGH / total * 360 : 0;
    document.getElementById("donut").style.background = `conic-gradient(
        #00e676 0deg ${lowDeg}deg,
        #ffd54f ${lowDeg}deg ${lowDeg + mediumDeg}deg,
        #ff3030 ${lowDeg + mediumDeg}deg 360deg
    )`;

    drawTrend(logs);
    renderLiveAnalytics(logs, counts);
    const table = document.getElementById("activityTable");
    table.innerHTML = "";
    logs.slice().reverse().slice(0, 8).forEach(log => {
        const row = document.createElement("tr");
        const activity = document.createElement("td");
        activity.textContent = log.activity || "Unknown activity";
        const time = document.createElement("td");
        time.textContent = log.time || "N/A";
        const level = document.createElement("td");
        const status = String(log.status || "LOW").toUpperCase();
        level.textContent = status;
        if (["LOW", "MEDIUM", "HIGH"].includes(status)) level.className = status.toLowerCase();
        row.append(activity, time, level);
        table.appendChild(row);
    });
    if (!total) table.innerHTML = '<tr><td colspan="3">No security events recorded in this time range.</td></tr>';

    const countsByActivity = {};
    logs.forEach(log => {
        const name = String(log.activity || "Unknown activity");
        countsByActivity[name] = (countsByActivity[name] || 0) + 1;
    });
    const sorted = Object.entries(countsByActivity).sort((a, b) => b[1] - a[1]).slice(0, 5);
    const top = document.getElementById("topActivities");
    top.innerHTML = "";
    if (!sorted.length) {
        top.textContent = "No activity data available for this time range.";
    } else {
        sorted.forEach(item => {
            const div = document.createElement("div");
            div.className = "activity-item";
            const name = document.createElement("strong");
            name.textContent = item[0];
            const count = document.createElement("span");
            count.style.color = "#42d9ff";
            count.textContent = " — " + item[1] + " event(s)";
            div.append(name, count);
            top.appendChild(div);
        });
    }
    renderAnalysis(logs, counts);
}

async function loadAnalytics() {
    try {
        const response = await fetch("/security-status", { cache: "no-store" });
        if (!response.ok) throw new Error("Security API unavailable");
        const data = await response.json();
        allLogs = Array.isArray(data.logs) ? data.logs : [];
        latestExplanation = data.explanation && typeof data.explanation === "object" ? data.explanation : {};
        renderAnalytics();
        document.getElementById("updated").innerText = "● Analytics updated: " + new Date().toLocaleTimeString();
    } catch (error) {
        document.getElementById("updated").innerText = "Analytics connection error: " + error.message;
        console.error(error);
    }
}

document.querySelectorAll(".filter-btn").forEach(button => {
    button.addEventListener("click", () => {
        selectedRange = button.dataset.range;
        document.querySelectorAll(".filter-btn").forEach(item => item.classList.remove("active"));
        button.classList.add("active");
        renderAnalytics();
    });
});

loadAnalytics();
setInterval(loadAnalytics, 5000);
window.addEventListener("resize", renderAnalytics);
</script>
</body>
</html>
""")
# ==========================================
# SECURITY CENTER PAGE
# ==========================================

@app.route("/security-center")
def security_center():
    return render_template_string("""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NEXORA AI | Security Center</title>

<style>
* {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
}

body {
    background: #020711;
    color: #eaf5ff;
    font-family: Arial, sans-serif;
    min-height: 100vh;
    padding: 22px;
}

.container {
    max-width: 1200px;
    margin: auto;
}

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 15px;
    border-bottom: 1px solid #07518a;
    padding-bottom: 18px;
    margin-bottom: 22px;
}

h1 {
    color: #00d9ff;
    font-size: 25px;
}

.subtitle {
    color: #91b8d8;
    font-size: 12px;
    margin-top: 7px;
}

.back {
    color: white;
    background: #082c50;
    border: 1px solid #008cff;
    border-radius: 8px;
    padding: 11px 15px;
    text-decoration: none;
    font-size: 13px;
}

.back:hover {
    background: #07518a;
}

.cards {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 14px;
    margin-bottom: 20px;
}

.card {
    background: linear-gradient(135deg, #071b2e, #020a17);
    padding: 19px;
    border-radius: 12px;
}

.card h3 {
    font-size: 13px;
    margin-bottom: 12px;
}

.card strong {
    font-size: 30px;
    color: white;
}

.low {
    border: 1px solid #00ff83;
}
.low h3 { color: #00ff83; }

.medium {
    border: 1px solid #ffbd00;
}
.medium h3 { color: #ffbd00; }

.high {
    border: 1px solid #ff153b;
}
.high h3 { color: #ff153b; }

.panel {
    background: linear-gradient(145deg, #071a30, #020b18);
    border: 1px solid #0077c9;
    border-radius: 13px;
    padding: 18px;
    margin-bottom: 18px;
}

.panel h2 {
    font-size: 17px;
    margin-bottom: 15px;
}

.filters {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 15px;
}

input, select {
    background: #020711;
    border: 1px solid #0875b9;
    color: white;
    padding: 11px;
    border-radius: 7px;
    font-size: 13px;
}

input {
    flex: 1;
    min-width: 180px;
}

select {
    min-width: 130px;
}

.table-wrap {
    width: 100%;
    overflow-x: auto;
}

table {
    width: 100%;
    min-width: 600px;
    border-collapse: collapse;
    font-size: 12px;
}

th, td {
    padding: 13px 11px;
    text-align: left;
    border-bottom: 1px solid #12314b;
}

th {
    background: #082c50;
    color: #aee3ff;
}

tbody tr {
    cursor: pointer;
}

tbody tr:hover {
    background: #0b2540;
}

.severity {
    display: inline-block;
    padding: 5px 10px;
    border-radius: 20px;
    font-size: 10px;
    font-weight: bold;
}

.severity.LOW { background: #008b50; }
.severity.MEDIUM { background: #b47b00; }
.severity.HIGH { background: #a50027; }
.severity.UNKNOWN { background: #35485c; }

#event-details {
    display: none;
    margin-top: 18px;
    padding: 16px;
    background: #041426;
    border: 1px solid #00d9ff;
    border-radius: 10px;
    overflow-wrap: anywhere;
}

#event-details h3 {
    color: #00d9ff;
    margin-bottom: 12px;
    font-size: 15px;
}

.detail-line {
    color: #c4ddf3;
    font-size: 13px;
    line-height: 1.8;
}

#result-count {
    color: #91b8d8;
    font-size: 11px;
    margin-bottom: 12px;
}

#connection-status {
    color: #00ff83;
    font-size: 12px;
}

@media(max-width: 650px) {
    body { padding: 12px; }
    .cards { grid-template-columns: 1fr; }
    h1 { font-size: 21px; }
}
</style>
</head>

<body>

<div class="container">

<header class="header">
    <div>
        <h1>⬡ NEXORA AI – Security Center</h1>
        <p class="subtitle">
            Security Event Monitoring · Threat Analysis · Event Details
        </p>
    </div>

    <a class="back" href="/">← Back to Dashboard</a>
</header>

<section class="cards">

    <div class="card low">
        <h3>LOW THREATS</h3>
        <strong id="low-count">0</strong>
    </div>

    <div class="card medium">
        <h3>MEDIUM THREATS</h3>
        <strong id="medium-count">0</strong>
    </div>

    <div class="card high">
        <h3>HIGH THREATS</h3>
        <strong id="high-count">0</strong>
    </div>

</section>

<section class="panel">

    <h2>⌕ Security Event Search & Filters</h2>

    <div class="filters">
        <input
            id="search-input"
            type="search"
            placeholder="Search activity or time..."
        >

        <select id="severity-filter">
            <option value="ALL">All Severity</option>
            <option value="LOW">LOW</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="HIGH">HIGH</option>
            <option value="UNKNOWN">UNKNOWN</option>
        </select>
    </div>

    <div id="result-count">Loading events...</div>

    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Time</th>
                    <th>Event Activity</th>
                    <th>Severity</th>
                </tr>
            </thead>

            <tbody id="event-list">
                <tr>
                    <td colspan="3">Loading security logs...</td>
                </tr>
            </tbody>
        </table>
    </div>

    <div id="event-details">
        <h3>▣ Security Event Details</h3>
        <div class="detail-line" id="detail-time"></div>
        <div class="detail-line" id="detail-activity"></div>
        <div class="detail-line" id="detail-severity"></div>
    </div>

</section>

<div id="connection-status">● CONNECTING...</div>

</div>

<script>
let allEvents = [];

function getSeverity(log) {
    const value = String(log.status || "UNKNOWN").toUpperCase();

    return ["LOW", "MEDIUM", "HIGH"].includes(value)
        ? value
        : "UNKNOWN";
}

function updateCounters() {
    let low = 0;
    let medium = 0;
    let high = 0;

    allEvents.forEach(log => {
        const level = getSeverity(log);

        if (level === "LOW") low++;
        if (level === "MEDIUM") medium++;
        if (level === "HIGH") high++;
    });

    document.getElementById("low-count").textContent = low;
    document.getElementById("medium-count").textContent = medium;
    document.getElementById("high-count").textContent = high;
}

function showEventDetails(log) {
    document.getElementById("event-details").style.display = "block";

    document.getElementById("detail-time").textContent =
        "Time: " + (log.time || "--");

    document.getElementById("detail-activity").textContent =
        "Activity: " + (log.activity || "Unknown Activity");

    document.getElementById("detail-severity").textContent =
        "Severity: " + getSeverity(log);
}

function renderEvents() {
    const search = document.getElementById("search-input")
        .value.toLowerCase().trim();

    const filter = document.getElementById("severity-filter").value;

    const filtered = allEvents.filter(log => {
        const activity = String(log.activity || "").toLowerCase();
        const time = String(log.time || "").toLowerCase();
        const severity = getSeverity(log);

        return (
            (activity.includes(search) || time.includes(search)) &&
            (filter === "ALL" || severity === filter)
        );
    });

    const list = document.getElementById("event-list");
    list.replaceChildren();

    document.getElementById("result-count").textContent =
        "Showing " + filtered.length + " of " + allEvents.length +
        " security events";

    if (filtered.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 3;
        cell.textContent = "No matching security events found.";

        row.appendChild(cell);
        list.appendChild(row);
        return;
    }

    filtered.slice().reverse().forEach(log => {
        const row = document.createElement("tr");

        const time = document.createElement("td");
        const activity = document.createElement("td");
        const severity = document.createElement("td");

        time.textContent = log.time || "--";
        activity.textContent = log.activity || "Unknown Activity";

        const level = getSeverity(log);

        severity.textContent = level;
        severity.className = "severity " + level;

        row.appendChild(time);
        row.appendChild(activity);
        row.appendChild(severity);

        row.addEventListener("click", function() {
            showEventDetails(log);
        });

        list.appendChild(row);
    });
}

async function loadSecurityCenter() {
    try {
        const response = await fetch("/security-status", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Security API connection failed");
        }

        const data = await response.json();

        allEvents = Array.isArray(data.logs) ? data.logs : [];

        updateCounters();
        renderEvents();

        document.getElementById("connection-status").textContent =
            "● SECURITY CENTER CONNECTED";

    } catch (error) {
        document.getElementById("connection-status").textContent =
            "● CONNECTION ERROR";

        console.error(error);
    }
}

document.getElementById("search-input")
    .addEventListener("input", renderEvents);

document.getElementById("severity-filter")
    .addEventListener("change", renderEvents);

loadSecurityCenter();

setInterval(loadSecurityCenter, 5000);
</script>

</body>
</html>
""")
# ==========================================
# NEXORA AI - SECURITY REPORTS
# ==========================================

@app.route("/reports")
def reports():

    return render_template_string("""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>NEXORA AI | Security Reports</title>

<style>
* {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
}

body {
    background: #020711;
    color: #eaf5ff;
    font-family: Arial, sans-serif;
    padding: 22px;
}

.container {
    max-width: 1200px;
    margin: auto;
}

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 22px;
    padding-bottom: 18px;
    border-bottom: 1px solid #07518a;
}

h1 {
    color: #00d9ff;
    font-size: 25px;
}

.back, button {
    background: #082c50;
    color: white;
    border: 1px solid #008cff;
    padding: 11px 15px;
    border-radius: 8px;
    text-decoration: none;
    cursor: pointer;
    font-weight: bold;
}

button:hover, .back:hover {
    background: #07518a;
}

.filters {
    display: flex;
    flex-wrap: wrap;
    align-items: end;
    gap: 12px;
    background: #071a30;
    border: 1px solid #07518a;
    padding: 18px;
    border-radius: 12px;
    margin-bottom: 20px;
}

.field {
    display: flex;
    flex-direction: column;
    gap: 7px;
}

label {
    color: #91b8d8;
    font-size: 12px;
}

input {
    background: #020711;
    color: white;
    border: 1px solid #0875b9;
    padding: 11px;
    border-radius: 7px;
}

.cards {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 14px;
    margin-bottom: 20px;
}

.card, .panel {
    background: linear-gradient(145deg, #071a30, #020b18);
    border: 1px solid #07518a;
    border-radius: 12px;
    padding: 18px;
}

.card p {
    color: #91b8d8;
    font-size: 12px;
}

.card h2 {
    font-size: 29px;
    margin-top: 12px;
}

.total { color: #42d9ff; }
.low { color: #00e676; }
.medium { color: #ffd54f; }
.high { color: #ff3030; }

.panel {
    margin-bottom: 18px;
}

.panel h2 {
    color: #42d9ff;
    font-size: 17px;
    margin-bottom: 16px;
}

.table-wrap {
    overflow-x: auto;
}

table {
    width: 100%;
    min-width: 550px;
    border-collapse: collapse;
}

th, td {
    padding: 13px;
    text-align: left;
    border-bottom: 1px solid #183754;
    font-size: 13px;
}

th {
    color: #42d9ff;
}

.note {
    color: #91a3bf;
    font-size: 12px;
    margin-top: 13px;
}

#reportStatus {
    color: #00e676;
    margin-bottom: 12px;
    font-size: 12px;
}

@media(max-width: 750px) {
    .cards {
        grid-template-columns: repeat(2, 1fr);
    }
}

@media(max-width: 450px) {
    body { padding: 12px; }
    .cards { gap: 9px; }
    .card { padding: 13px; }
    .card h2 { font-size: 23px; }
}

/* PDF / PRINT DESIGN */
.pdf-cover {
    display: none;
}

@media print {
    @page { size: A4; margin: 16mm; }

    .pdf-cover {
        display: flex !important;
        min-height: 255mm;
        page-break-after: always;
        break-after: page;
        flex-direction: column;
        justify-content: space-between;
        padding: 28mm 18mm 18mm;
        color: #10243b !important;
        background: #f4f8fc !important;
        border: 2px solid #0875b9;
        position: relative;
    }

    .pdf-brand {
        display: flex;
        align-items: center;
        gap: 16px;
        color: #06345b !important;
    }

    .pdf-shield {
        width: 58px;
        height: 58px;
        border: 3px solid #008cff;
        border-radius: 18px 18px 22px 22px;
        display: flex;
        align-items: center;
        justify-content: center;
        color: #0077bd !important;
        font-size: 27px;
        font-weight: 800;
    }

    .pdf-brand-name { font-size: 27px; font-weight: 800; letter-spacing: 3px; }
    .pdf-brand-tag { font-size: 10px; letter-spacing: 2px; margin-top: 5px; color: #42617c !important; }
    .pdf-cover-main { margin-top: 35mm; }
    .pdf-cover-kicker { color: #0077bd !important; font-size: 12px; font-weight: bold; letter-spacing: 3px; }
    .pdf-cover h2 { color: #102f4d !important; font-size: 34px; line-height: 1.2; margin: 16px 0; }
    .pdf-cover-desc { color: #45617a !important; font-size: 14px; line-height: 1.7; max-width: 480px; }
    .pdf-cover-meta { border-top: 1px solid #b7cddd; padding-top: 18px; color: #28455e !important; font-size: 12px; line-height: 2; }
    .pdf-cover-meta strong { color: #102f4d !important; }
    .pdf-cover-footer { color: #58748b !important; font-size: 10px; letter-spacing: 1px; }

    body {
        background: white;
        color: black;
        padding: 10px;
    }

    .header .back,
    .filters,
    .print-button,
    #reportStatus {
        display: none !important;
    }

    .header h1,
    .panel h2,
    th,
    td,
    .card p,
    .card h2,
    .note {
        color: black !important;
    }

    .card, .panel {
        background: white !important;
        border: 1px solid #777 !important;
        break-inside: avoid;
    }

    th, td {
        border-bottom: 1px solid #aaa;
    }

    .container {
        max-width: 100%;
    }
}
</style>
</head>

<body>

<div class="container">

    <section class="pdf-cover">
        <div class="pdf-brand">
            <div class="pdf-shield">N</div>
            <div>
                <div class="pdf-brand-name">NEXORA AI</div>
                <div class="pdf-brand-tag">ENTERPRISE INTELLIGENCE PLATFORM</div>
            </div>
        </div>
        <div class="pdf-cover-main">
            <div class="pdf-cover-kicker">CONFIDENTIAL · SECURITY DOCUMENTATION</div>
            <h2>Enterprise<br>Security Report</h2>
            <p class="pdf-cover-desc">AI-powered analysis and date-wise summary of security events recorded by the NEXORA AI platform.</p>
        </div>
        <div class="pdf-cover-meta">
            <div><strong>Report generated:</strong> <span id="pdfReportDate">—</span></div>
            <div><strong>Reporting period:</strong> <span id="pdfReportPeriod">All available records</span></div>
            <div><strong>Total recorded events:</strong> <span id="pdfReportTotal">0</span></div>
        </div>
        <div class="pdf-cover-footer">NEXORA AI  |  SECURITY OPERATIONS</div>
    </section>

    <header class="header">
        <h1>📄 NEXORA AI - SECURITY REPORTS</h1>
        <a href="/" class="back">← Dashboard</a>
    </header>

    <section class="filters">

        <div class="field">
            <label>FROM DATE</label>
            <input type="date" id="fromDate">
        </div>

        <div class="field">
            <label>TO DATE</label>
            <input type="date" id="toDate">
        </div>

        <button onclick="generateReport()">
            GENERATE REPORT
        </button>

        <button class="print-button" onclick="downloadPDF()">
            📥 DOWNLOAD PDF
        </button>

    </section>

    <div id="reportStatus">
        Connecting to security records...
    </div>

    <section class="cards">

        <div class="card">
            <p>TOTAL EVENTS</p>
            <h2 class="total" id="totalCount">0</h2>
        </div>

        <div class="card">
            <p>LOW THREATS</p>
            <h2 class="low" id="lowCount">0</h2>
        </div>

        <div class="card">
            <p>MEDIUM THREATS</p>
            <h2 class="medium" id="mediumCount">0</h2>
        </div>

        <div class="card">
            <p>HIGH THREATS</p>
            <h2 class="high" id="highCount">0</h2>
        </div>

    </section>

    <section class="panel ai-report-panel" style="margin-bottom:22px;">
        <h2>✦ AI-POWERED SECURITY ANALYSIS</h2>
        <p class="note">Generate an AI-written summary based on recorded NEXORA AI security events.</p>
        <button type="button" id="generateAIReportButton" onclick="generateAISecurityReport()">
            ✦ GENERATE AI SECURITY REPORT
        </button>
        <div id="aiReportOutput" style="white-space:pre-wrap;line-height:1.7;margin-top:16px;color:#d9eaff;">
            AI report has not been generated yet.
        </div>
    </section>

    <section class="panel">

        <h2>▤ DATE-WISE SECURITY ACTIVITY REPORT</h2>

        <div class="table-wrap">

            <table>
                <thead>
                    <tr>
                        <th>DATE / TIME</th>
                        <th>SECURITY ACTIVITY</th>
                        <th>THREAT LEVEL</th>
                    </tr>
                </thead>

                <tbody id="reportTable">
                    <tr>
                        <td colspan="3">Loading reports...</td>
                    </tr>
                </tbody>
            </table>

        </div>

        <p class="note" id="reportCount">
            Total events: 0
        </p>

    </section>

    <p class="note">
        NEXORA AI | Enterprise Intelligence Platform
    </p>

</div>

<script>

let allLogs = [];
let filteredLogs = [];

function getDatePart(value) {

    const text = String(value || "");

    // Expected security log format: YYYY-MM-DD HH:MM:SS
    if (/^\\d{4}-\\d{2}-\\d{2}/.test(text)) {
        return text.substring(0, 10);
    }

    // Also supports DD-MM-YYYY
    const match = text.match(/^(\\d{2})-(\\d{2})-(\\d{4})/);

    if (match) {
        return match[3] + "-" + match[2] + "-" + match[1];
    }

    return "";
}

function updateReport() {

    const from = document.getElementById("fromDate").value;
    const to = document.getElementById("toDate").value;

    filteredLogs = allLogs.filter(log => {

        const date = getDatePart(log.time);

        if (!date) return false;

        if (from && date < from) return false;
        if (to && date > to) return false;

        return true;

    });

    let low = 0;
    let medium = 0;
    let high = 0;

    filteredLogs.forEach(log => {

        const level = String(log.status || "LOW").toUpperCase();

        if (level === "LOW") low++;
        else if (level === "MEDIUM") medium++;
        else if (level === "HIGH") high++;

    });

    document.getElementById("totalCount").textContent =
        filteredLogs.length;

    document.getElementById("lowCount").textContent = low;
    document.getElementById("mediumCount").textContent = medium;
    document.getElementById("highCount").textContent = high;

    const table = document.getElementById("reportTable");
    table.replaceChildren();

    if (filteredLogs.length === 0) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 3;
        cell.textContent = "No security events found for selected dates.";

        row.appendChild(cell);
        table.appendChild(row);

    } else {

        filteredLogs.slice().reverse().forEach(log => {

            const row = document.createElement("tr");

            const time = document.createElement("td");
            time.textContent = log.time || "N/A";

            const activity = document.createElement("td");
            activity.textContent = log.activity || "Unknown Activity";

            const threat = document.createElement("td");
            const level = String(log.status || "LOW").toUpperCase();

            threat.textContent = level;

            if (["LOW", "MEDIUM", "HIGH"].includes(level)) {
                threat.className = level.toLowerCase();
            }

            row.append(time, activity, threat);
            table.appendChild(row);

        });

    }

    document.getElementById("reportCount").textContent =
        "Total events in selected period: " + filteredLogs.length;

    document.getElementById("reportStatus").textContent =
        "● REPORT GENERATED SUCCESSFULLY";

}

async function loadReports() {

    try {

        const response = await fetch("/security-status", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Security API connection failed");
        }

        const data = await response.json();

        allLogs = Array.isArray(data.logs) ? data.logs : [];

        updateReport();

    } catch (error) {

        document.getElementById("reportStatus").textContent =
            "● REPORT CONNECTION ERROR: " + error.message;

        console.error(error);

    }

}

function generateReport() {

    const from = document.getElementById("fromDate").value;
    const to = document.getElementById("toDate").value;

    if (from && to && from > to) {
        alert("FROM DATE cannot be later than TO DATE.");
        return;
    }

    updateReport();

}

async function generateAISecurityReport() {

    const button = document.getElementById("generateAIReportButton");
    const output = document.getElementById("aiReportOutput");

    button.disabled = true;
    button.textContent = "GENERATING AI REPORT...";
    output.textContent = "NEXORA AI is analyzing the recorded security events. Please wait...";

    try {
        const response = await fetch("/generate-ai-security-report", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                from: document.getElementById("fromDate").value,
                to: document.getElementById("toDate").value
            }),
            cache: "no-store"
        });
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || data.report || "Unable to generate AI report.");
        }

        output.textContent = data.report || "No report content returned.";
    } catch (error) {
        output.textContent = "AI REPORT ERROR: " + error.message;
    } finally {
        button.disabled = false;
        button.textContent = "✦ GENERATE AI SECURITY REPORT";
    }

}

function downloadPDF() {

    if (filteredLogs.length === 0) {
        alert("No security events available for PDF report.");
        return;
    }

    const today = new Date();
    document.getElementById("pdfReportDate").textContent =
        today.toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });

    const from = document.getElementById("fromDate").value;
    const to = document.getElementById("toDate").value;
    let period = "All available records";
    if (from && to) period = from + " to " + to;
    else if (from) period = "From " + from;
    else if (to) period = "Up to " + to;
    document.getElementById("pdfReportPeriod").textContent = period;
    document.getElementById("pdfReportTotal").textContent = filteredLogs.length;

    window.print();

}

loadReports();

</script>

</body>
</html>
""")
# ==========================================
# MAIN DASHBOARD
# ==========================================

@app.route("/")
def home():

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
<title>NEXORA AI - Enterprise Intelligence Platform</title>
<meta name="viewport" content="width=device-width, initial-scale=1">

<style>
* {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
    font-family: Arial, sans-serif;
}

body {
    background: #030b18;
    color: #eaf4ff;
}

.layout {
    display: flex;
    min-height: 100vh;
}

.sidebar {
    width: 225px;
    min-width: 225px;
    background: linear-gradient(180deg,#020814,#071b35,#020814);
    border-right: 1px solid #07518a;
    padding: 22px 14px;
}

.brand {
    text-align: center;
    color: #28baff;
    font-size: 23px;
    font-weight: bold;
    letter-spacing: 2px;
    margin-bottom: 35px;
    text-shadow: 0 0 12px #008cff;
}

.nav-title {
    color: #527b9e;
    font-size: 11px;
    margin: 20px 10px 10px;
    letter-spacing: 2px;
}

.nav a {
    display: block;
    color: #a9c8e8;
    text-decoration: none;
    padding: 13px 12px;
    margin: 5px 0;
    border-radius: 7px;
    font-size: 14px;
}

.nav a:hover, .nav a.active {
    background: #07345b;
    color: #39bdff;
    box-shadow: inset 3px 0 #20aaff;
}

.main {
    flex: 1;
    min-width: 0;
    padding: 22px;
}

.topbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 22px;
}

.topbar h1 {
    font-size: 25px;
    color: #e5f5ff;
}

.top-info {
    display: flex;
    align-items: center;
    gap: 15px;
    color: #9dc6e8;
    font-size: 13px;
}

.online { color: #36e69a; }

.admin {
    border: 1px solid #0879bd;
    background: #08213b;
    color: #49bdff;
    padding: 10px 15px;
    border-radius: 7px;
}

.admin-wrap {
    position: relative;
}

.admin {
    cursor: pointer;
    font-weight: bold;
}

.admin-menu {
    display: none;
    position: absolute;
    right: 0;
    top: calc(100% + 8px);
    min-width: 185px;
    background: #081a2e;
    border: 1px solid #0879bd;
    border-radius: 8px;
    box-shadow: 0 8px 22px rgba(0,0,0,.45);
    z-index: 1000;
    overflow: hidden;
}

.admin-menu.show {
    display: block;
}

.admin-menu a {
    display: block;
    padding: 12px 14px;
    color: #b9dcf7;
    text-decoration: none;
    font-size: 13px;
}

.admin-menu a:hover {
    background: #07345b;
    color: #39bdff;
}

.admin-menu a.logout-link {
    color: #ff7885;
    border-top: 1px solid #17344f;
}

.hero {
    min-height: 205px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 15px;
    padding: 25px;
    border: 1px solid #07518a;
    border-radius: 12px;
    background: linear-gradient(110deg,#071a31,#09284b,#061225);
    box-shadow: 0 0 22px #001c3a;
    margin-bottom: 22px;
    overflow: hidden;
}

.hero h2 {
    color: #37baff;
    font-size: 27px;
    margin-bottom: 12px;
}

.hero p {
    color: #a5c6e5;
    line-height: 1.7;
    font-size: 14px;
}

.hero-art {
    width: 210px;
    height: 155px;
    position: relative;
    flex-shrink: 0;
    display: flex;
    justify-content: center;
    align-items: center;
    background: radial-gradient(ellipse,#123c65 0%,#071a30 55%,transparent 75%);
}

.hood {
    position: relative;
    width: 105px;
    height: 130px;
    background: linear-gradient(140deg,#132d48,#020812);
    clip-path: polygon(50% 0%,85% 18%,100% 55%,90% 100%,10% 100%,0 55%,15% 18%);
    filter: drop-shadow(0 0 12px #009dff);
}

.face {
    position: absolute;
    top: 43px;
    left: 28px;
    width: 50px;
    height: 58px;
    background: #071321;
    border: 1px solid #087dc0;
    border-radius: 40% 40% 35% 35%;
}

.face:before, .face:after {
    content: "";
    position: absolute;
    top: 23px;
    width: 12px;
    height: 3px;
    background: #25dfff;
    box-shadow: 0 0 9px #00cfff;
}

.face:before { left: 7px; }
.face:after { right: 7px; }

.hero-glow {
    position: absolute;
    width: 145px;
    height: 145px;
    border: 1px solid #087fc1;
    border-radius: 50%;
    opacity: .4;
}

.cards {
    display: grid;
    grid-template-columns: repeat(4,minmax(0,1fr));
    gap: 14px;
    margin-bottom: 20px;
}

.card {
    background: #081a2e;
    border: 1px solid #123b5e;
    padding: 18px;
    border-radius: 10px;
}

.card h3 {
    color: #8eb5d7;
    font-size: 13px;
    margin-bottom: 13px;
}

.card-symbol {
    font-size: 20px;
    margin-right: 7px;
}

.number {
    font-size: 30px;
    font-weight: bold;
}

.low { color: #26df91; }
.medium { color: #ffc247; }
.high { color: #ff4659; }
.total { color: #39baff; }

.grid {
    display: grid;
    grid-template-columns: repeat(2,minmax(0,1fr));
    gap: 18px;
    margin-bottom: 20px;
}

.panel {
    background: #081a2e;
    border: 1px solid #123b5e;
    border-radius: 10px;
    padding: 19px;
    min-width: 0;
    margin-bottom: 20px;
}

.panel h3 {
    color: #42baff;
    font-size: 16px;
    margin-bottom: 17px;
}

.status-box {
    border: 1px solid #087c53;
    background: #062b27;
    padding: 20px;
    border-radius: 8px;
}

.status-box strong {
    color: #36e69a;
    font-size: 20px;
}

.status-box p {
    color: #9dcbbd;
    font-size: 13px;
    margin-top: 10px;
}

.siren-panel {
    border: 1px solid #a52d42;
    background: linear-gradient(120deg,#310d1b,#180d19);
}

.siren-panel h3 { color: #ff596a; }

.siren-status {
    color: #ff6978;
    margin-bottom: 15px;
    font-size: 14px;
}

.btn {
    padding: 11px 15px;
    border: 0;
    border-radius: 6px;
    cursor: pointer;
    font-weight: bold;
    margin: 4px 5px 4px 0;
}

.enable {
    background: #d92743;
    color: white;
}

.stop {
    background: #233c55;
    color: white;
}

.btn:hover { filter: brightness(1.2); }

.table-wrap { overflow-x: auto; }

table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
    min-width: 450px;
}

th, td {
    padding: 12px 10px;
    text-align: left;
    border-bottom: 1px solid #17344f;
}

th { color: #5dbdff; }
td { color: #c0d7eb; }

.level-low { color: #30e59a; font-weight: bold; }
.level-medium { color: #ffc247; font-weight: bold; }
.level-high { color: #ff4a5d; font-weight: bold; }

/* SECURITY ANALYSIS GRAPH */

.threat-graph {
    background: #071526;
    border: 1px solid #173b5c;
    border-radius: 8px;
    padding: 20px;
}

.threat-row {
    margin-bottom: 22px;
}

.threat-row:last-child {
    margin-bottom: 0;
}

.threat-meta {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 9px;
    font-size: 13px;
    font-weight: bold;
}

.threat-track {
    width: 100%;
    height: 15px;
    background: #142b40;
    border-radius: 20px;
    overflow: hidden;
}

.threat-fill {
    height: 100%;
    width: 0%;
    border-radius: 20px;
    transition: width 0.6s ease;
}

.low-bar {
    background: linear-gradient(90deg,#087e55,#30e59a);
    box-shadow: 0 0 10px #16bd7b;
}

.medium-bar {
    background: linear-gradient(90deg,#a66b0b,#ffc247);
    box-shadow: 0 0 10px #ffc247;
}

.high-bar {
    background: linear-gradient(90deg,#a71932,#ff4a5d);
    box-shadow: 0 0 10px #ff4a5d;
}

.analysis {
    background: #101b2d;
    border: 1px solid #5a2639;
    padding: 17px;
    border-radius: 8px;
    line-height: 1.8;
}

.analysis strong { color: #ff6477; }

.footer {
    text-align: center;
    color: #557894;
    font-size: 12px;
    padding: 20px;
}

@media(max-width:950px) {
    .cards { grid-template-columns: repeat(2,minmax(0,1fr)); }
}

@media(max-width:700px) {
    .layout { flex-direction: column; }
    .sidebar { width: 100%; }
    .nav { display: flex; flex-wrap: wrap; }
    .nav a { padding: 9px; font-size: 12px; }
    .main { padding: 13px; }
    .grid { grid-template-columns: 1fr; }
    .hero { padding: 17px; }
    .hero-art { width: 110px; }
    .hero h2 { font-size: 20px; }
}
</style>
</head>

<body>

<div class="layout">

<aside class="sidebar">

<div class="brand">⬡ NEXORA AI</div>

<div class="nav-title">MAIN MENU</div>

<nav class="nav">
<a href="/" class="active">▦ Dashboard</a>
<a href="/ai-engine">✦ AI Intelligence</a>
<a href="/security-center">◈ Security Center</a>
<a href="/threat-monitoring">🔴 Threat Monitoring</a>
<a href="/security-scan">🛡️ Automatic Scanner</a>
<a href="/email-settings">✉️ Email Integration</a>
</nav>

<div class="nav-title">MANAGEMENT</div>

<nav class="nav">
<a href="/analytics">▤ Analytics</a>
<a href="/reports">▧ Reports</a>
<a href="#settings">⚙ Settings</a>
<a href="#about">ⓘ About</a>
{% if session.get('user', {}).get('role', '').lower() == 'admin' %}
<a href="/admin">⬡ Admin Dashboard</a>
<a href="/user-management">👤 Create User</a>
<a href="/users">👥 User Management</a>
{% endif %}
</nav>

</aside>

<main class="main">

<header class="topbar">
<div>
<h1>NEXORA AI - Enterprise Intelligence Platform</h1>
<p style="color:#77a9ce;font-size:13px;margin-top:7px">
Advanced Threat Detection | Real-Time Monitoring | AI-Powered Security
</p>
</div>

<div class="top-info">
<span class="online">● SYSTEM ONLINE</span>
<span id="clock">--:--:--</span>

<div class="admin-wrap">
    <button type="button" class="admin" id="adminButton"
            onclick="toggleAdminMenu()" aria-expanded="false">
        ADMIN ▾
    </button>

    <div class="admin-menu" id="adminMenu">
        {% if session.get('user', {}).get('role', '').lower() == 'admin' %}<a href="/admin">👤 Admin Panel</a>{% endif %}
        <a href="/logout" class="logout-link">↪ Logout</a>
    </div>
</div>
</div>
</header>

<!-- HACKER HERO -->

<section class="hero">

<div>
<h2>WELCOME TO NEXORA AI</h2>
<p>Enterprise Intelligence & Cyber Security Platform</p>
<p>Real-time threat monitoring and intelligent security analysis.</p>
</div>

<div class="hero-art">
<div class="hero-glow"></div>
<div class="hood">
<div class="face"></div>
</div>
</div>

</section>

<!-- THREAT CARDS -->

<section class="cards">

<div class="card">
<h3>📊 TOTAL SECURITY EVENTS</h3>
<div class="number total" id="totalCount">0</div>
</div>

<div class="card">
<h3><span class="card-symbol">🛡️</span>LOW THREATS</h3>
<div class="number low" id="lowCount">0</div>
</div>

<div class="card">
<h3><span class="card-symbol">⚠️</span>MEDIUM THREATS</h3>
<div class="number medium" id="mediumCount">0</div>
</div>

<div class="card">
<h3><span class="card-symbol">🚨</span>HIGH THREATS</h3>
<div class="number high" id="highCount">0</div>
</div>

</section>

<!-- STATUS AND SIREN -->

<section class="grid">

<div class="panel">
<h3>◈ LIVE SECURITY STATUS</h3>

<div class="status-box">
<strong id="securityStatus">SYSTEM SECURE</strong>
<p id="statusMessage">Monitoring security activity...</p>
<p>Automatic monitoring: Every 5 seconds</p>
</div>
</div>

<div class="panel siren-panel">

<h3>🔔 SIREN ALARM CONTROL</h3>

<div class="siren-status" id="sirenStatus">
Siren is currently disabled.
</div>

<button class="btn enable" onclick="enableDashboardSiren()">
ENABLE SIREN
</button>

<button class="btn stop" onclick="stopDashboardSiren()">
STOP ALARM
</button>

<p style="color:#bd8791;font-size:12px;margin-top:13px">
Enable siren to allow browser audio alerts for new HIGH threats.
</p>

</div>
</section>

<!-- RECENT THREAT ACTIVITY -->

<section class="panel">

<h3>▤ RECENT THREAT ACTIVITY</h3>

<div class="table-wrap">
<table>
<thead>
<tr>
<th>ACTIVITY</th>
<th>TIME</th>
<th>THREAT LEVEL</th>
</tr>
</thead>
<tbody id="activityTable">
<tr><td colspan="3">Loading security activity...</td></tr>
</tbody>
</table>
</div>

</section>

<!-- SECURITY ANALYSIS GRAPH -->

<section class="panel">

<h3>📊 SECURITY ANALYSIS - THREAT DISTRIBUTION</h3>

<div class="threat-graph">

    <div class="threat-row">
        <div class="threat-meta">
            <span style="color:#30e59a">● LOW THREATS</span>
            <span id="graphLowCount">0</span>
        </div>
        <div class="threat-track">
            <div class="threat-fill low-bar" id="graphLowBar"></div>
        </div>
    </div>

    <div class="threat-row">
        <div class="threat-meta">
            <span style="color:#ffc247">● MEDIUM THREATS</span>
            <span id="graphMediumCount">0</span>
        </div>
        <div class="threat-track">
            <div class="threat-fill medium-bar" id="graphMediumBar"></div>
        </div>
    </div>

    <div class="threat-row">
        <div class="threat-meta">
            <span style="color:#ff4a5d">● HIGH THREATS</span>
            <span id="graphHighCount">0</span>
        </div>
        <div class="threat-track">
            <div class="threat-fill high-bar" id="graphHighBar"></div>
        </div>
    </div>

</div>

<p style="color:#6f98b9;font-size:11px;margin-top:14px">
LIVE THREAT DISTRIBUTION | AUTO UPDATE: 5 SECONDS
</p>

</section>

<!-- SECURITY ACTIVITY LOGS -->

<section class="panel">

<h3>📋 SECURITY ACTIVITY LOGS</h3>

<div class="table-wrap">
<table>
<thead>
<tr>
<th>EVENT DETAILS</th>
<th>DATE / TIME</th>
<th>SECURITY STATUS</th>
</tr>
</thead>
<tbody id="securityLogsTable">
<tr><td colspan="3">Loading security logs...</td></tr>
</tbody>
</table>
</div>

</section>

<!-- LATEST THREAT ANALYSIS -->

<section class="panel">

<h3>✦ LATEST THREAT ANALYSIS</h3>

<div class="analysis">
<strong id="analysisLevel">LOW</strong>
<p id="analysisAction">Continue routine monitoring.</p>
<p id="analysisReason">Waiting for security analysis...</p>
</div>

</section>

<div class="footer">
NEXORA AI | Enterprise Intelligence Platform
</div>

</main>
</div>

<script>

/* ADMIN MENU */

function toggleAdminMenu() {
    const menu = document.getElementById("adminMenu");
    const button = document.getElementById("adminButton");

    const isOpen = menu.classList.toggle("show");
    button.setAttribute("aria-expanded", String(isOpen));
}

document.addEventListener("click", function(event) {
    const wrap = document.querySelector(".admin-wrap");
    const menu = document.getElementById("adminMenu");
    const button = document.getElementById("adminButton");

    if (wrap && !wrap.contains(event.target)) {
        menu.classList.remove("show");
        button.setAttribute("aria-expanded", "false");
    }
});


/* CLOCK */

function updateClock() {
    document.getElementById("clock").innerText =
        new Date().toLocaleTimeString();
}

updateClock();
setInterval(updateClock,1000);


/* DASHBOARD SIREN */

let dashboardAudio = null;
let dashboardOscillator = null;
let dashboardGain = null;
let dashboardSirenTimer = null;
let dashboardSoundEnabled = false;
let dashboardAlarmActive = false;


function startDashboardSiren() {

    if (!dashboardSoundEnabled || dashboardAlarmActive) return;

    if (!dashboardAudio || dashboardAudio.state !== "running") return;

    dashboardAlarmActive = true;

    dashboardOscillator = dashboardAudio.createOscillator();
    dashboardGain = dashboardAudio.createGain();

    dashboardOscillator.type = "sawtooth";
    dashboardOscillator.frequency.value = 880;

    dashboardGain.gain.value = 0.12;

    dashboardOscillator.connect(dashboardGain);
    dashboardGain.connect(dashboardAudio.destination);

    dashboardOscillator.start();

    let tone = false;

    dashboardSirenTimer = setInterval(() => {

        if (!dashboardOscillator || !dashboardAudio) return;

        tone = !tone;

        dashboardOscillator.frequency.setTargetAtTime(
            tone ? 880 : 660,
            dashboardAudio.currentTime,
            0.05
        );

    },400);

    document.getElementById("sirenStatus").innerText =
        "🚨 ALARM ACTIVE - HIGH THREAT DETECTED!";

}


async function enableDashboardSiren() {

    try {

        const AudioClass =
            window.AudioContext || window.webkitAudioContext;

        if (!AudioClass) {
            alert("Audio is not supported in this browser.");
            return;
        }

        if (!dashboardAudio) {
            dashboardAudio = new AudioClass();
        }

        await dashboardAudio.resume();

        dashboardSoundEnabled = true;

        startDashboardSiren();

        document.getElementById("sirenStatus").innerText =
            "🔊 SIREN ENABLED - ALARM ACTIVE";

    } catch(error) {

        console.error("Siren error:",error);
        alert("Unable to start siren. Check browser audio settings.");

    }

}


function stopDashboardSiren() {

    dashboardAlarmActive = false;

    if (dashboardSirenTimer) {
        clearInterval(dashboardSirenTimer);
        dashboardSirenTimer = null;
    }

    if (dashboardOscillator) {
        try {
            dashboardOscillator.stop();
        } catch(e) {}

        dashboardOscillator.disconnect();
        dashboardOscillator = null;
    }

    if (dashboardGain) {
        dashboardGain.disconnect();
        dashboardGain = null;
    }

    document.getElementById("sirenStatus").innerText =
        dashboardSoundEnabled
        ? "Siren enabled. Alarm stopped."
        : "Siren is currently disabled.";

}


/* SECURITY DATA */

let knownHighEvents = null;

function eventKey(log) {
    return String(log.id || "") + "|" +
           String(log.time || "") + "|" +
           String(log.activity || "") + "|" +
           String(log.status || "");
}


function safeText(value) {
    return String(value || "").replace(/[&<>"']/g, c => ({
        "&":"&amp;",
        "<":"&lt;",
        ">":"&gt;",
        '"':"&quot;",
        "'":"&#39;"
    })[c]);
}


/* SECURITY ANALYSIS GRAPH */

function updateSecurityGraph(low, medium, high) {

    const maxValue = Math.max(low, medium, high, 1);

    document.getElementById("graphLowCount").innerText = low;
    document.getElementById("graphMediumCount").innerText = medium;
    document.getElementById("graphHighCount").innerText = high;

    document.getElementById("graphLowBar").style.width =
        (low / maxValue * 100) + "%";

    document.getElementById("graphMediumBar").style.width =
        (medium / maxValue * 100) + "%";

    document.getElementById("graphHighBar").style.width =
        (high / maxValue * 100) + "%";
}


async function loadSecurityData() {

    try {

        const response = await fetch("/security-status", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Security API request failed");
        }

        const data = await response.json();

        const logs = data.logs || [];

        let low = 0;
        let medium = 0;
        let high = 0;

        logs.forEach(log => {

            const level = String(log.status || "").toUpperCase();

            if (level === "LOW") low++;
            if (level === "MEDIUM") medium++;
            if (level === "HIGH") high++;

        });

        document.getElementById("totalCount").innerText = logs.length;
        document.getElementById("lowCount").innerText = low;
        document.getElementById("mediumCount").innerText = medium;
        document.getElementById("highCount").innerText = high;

        /* UPDATE SECURITY GRAPH */

        updateSecurityGraph(low, medium, high);


        /* DETECT NEW HIGH EVENTS */

        const currentHighEvents = logs
            .filter(log =>
                String(log.status || "").toUpperCase() === "HIGH"
            )
            .map(eventKey);

        if (knownHighEvents === null) {

            knownHighEvents = new Set(currentHighEvents);

        } else {

            const newHighEvents = currentHighEvents.filter(
                key => !knownHighEvents.has(key)
            );

            if (newHighEvents.length > 0) {

                document.getElementById("sirenStatus").innerText =
                    "🚨 NEW HIGH THREAT DETECTED!";

                if (dashboardSoundEnabled) {
                    startDashboardSiren();
                }

            }

            knownHighEvents = new Set(currentHighEvents);

        }


        /* LIVE SECURITY STATUS */

        const status = String(data.status || "LOW").toUpperCase();

        const statusElement =
            document.getElementById("securityStatus");

        if (status === "HIGH") {

            statusElement.innerText = "HIGH THREAT DETECTED";
            statusElement.style.color = "#ff4659";

            document.getElementById("statusMessage").innerText =
                "Immediate security investigation is recommended.";

        } else if (status === "MEDIUM") {

            statusElement.innerText = "WARNING - MEDIUM THREAT";
            statusElement.style.color = "#ffc247";

            document.getElementById("statusMessage").innerText =
                "Suspicious activity detected. Please review.";

        } else {

            statusElement.innerText = "SYSTEM SECURE";
            statusElement.style.color = "#36e69a";

            document.getElementById("statusMessage").innerText =
                "No high-priority threat reported by the latest status.";

        }


        /* RECENT THREAT ACTIVITY TABLE */

        const table = document.getElementById("activityTable");

        if (logs.length === 0) {

            table.innerHTML =
                '<tr><td colspan="3">No security activity available.</td></tr>';

        } else {

            table.innerHTML = logs.slice(0,10).map(log => {

                const level =
                    String(log.status || "LOW").toUpperCase();

                const css =
                    level === "HIGH" ? "level-high" :
                    level === "MEDIUM" ? "level-medium" :
                    "level-low";

                return `
                    <tr>
                        <td>${safeText(log.activity)}</td>
                        <td>${safeText(log.time)}</td>
                        <td class="${css}">${safeText(level)}</td>
                    </tr>
                `;

            }).join("");

        }


        /* SECURITY ACTIVITY LOGS TABLE */

        const logsTable =
            document.getElementById("securityLogsTable");

        if (logs.length === 0) {

            logsTable.innerHTML =
                '<tr><td colspan="3">No security logs available.</td></tr>';

        } else {

            logsTable.innerHTML = logs.slice(0,15).map(log => {

                const level =
                    String(log.status || "LOW").toUpperCase();

                const css =
                    level === "HIGH" ? "level-high" :
                    level === "MEDIUM" ? "level-medium" :
                    "level-low";

                return `
                    <tr>
                        <td>${safeText(log.activity)}</td>
                        <td>${safeText(log.time)}</td>
                        <td class="${css}">${safeText(level)}</td>
                    </tr>
                `;

            }).join("");

        }


        /* LATEST THREAT ANALYSIS */

        const explanation = data.explanation || {};

        const analysisLevel =
            String(explanation.level || status).toUpperCase();

        const analysisColor =
            analysisLevel === "HIGH" ? "#ff4659" :
            analysisLevel === "MEDIUM" ? "#ffc247" :
            "#36e69a";

        const levelElement =
            document.getElementById("analysisLevel");

        levelElement.innerText = analysisLevel;
        levelElement.style.color = analysisColor;

        document.getElementById("analysisAction").innerText =
            explanation.action || "Continue routine monitoring.";

        document.getElementById("analysisReason").innerText =
            explanation.reason || "No security activity available.";


    } catch(error) {

        console.error("Dashboard update error:",error);

        document.getElementById("securityStatus").innerText =
            "CONNECTION ERROR";

        document.getElementById("statusMessage").innerText =
            "Unable to connect to security server.";

    }

}


loadSecurityData();
setInterval(loadSecurityData,5000);

</script>

</body>
</html>
""")

# ==========================================
# AI ENGINE PAGE
# ==========================================

@app.route("/ai-engine")
def ai_engine():
    return render_template_string("""
<!DOCTYPE html>
<html lang="en">
<head>

<title>NEXORA AI Engine</title>

<meta name="viewport"
content="width=device-width, initial-scale=1">

<style>
* {
    box-sizing: border-box;
}

body {
    margin: 0;
    padding: 25px;
    background: #020711;
    color: white;
    font-family: Arial, sans-serif;
}

a {
    color: #00d9ff;
    text-decoration: none;
}

.chat {
    background: #071a30;
    border: 1px solid #008cff;
    border-radius: 15px;
    padding: 25px;
    max-width: 850px;
    margin: 40px auto;
    box-shadow: 0 0 25px #008cff22;
}

h1 {
    color: #00d9ff;
}

#messages {
    min-height: 250px;
    max-height: 450px;
    overflow-y: auto;
    padding: 15px;
    margin: 20px 0;
    background: #020711;
    border-radius: 10px;
    color: #b9d5e9;
    line-height: 1.7;
    overflow-wrap: anywhere;
}

.input-area {
    display: flex;
    gap: 10px;
}

input {
    flex: 1;
    min-width: 0;
    padding: 14px;
    background: #020711;
    color: white;
    border: 1px solid #00d9ff;
    border-radius: 7px;
    font-size: 15px;
}

button {
    padding: 14px 22px;
    background: #00d9ff;
    color: #07111f;
    border: none;
    border-radius: 7px;
    cursor: pointer;
    font-weight: bold;
}

@media(max-width:550px) {
    .input-area {
        flex-direction: column;
    }

    button {
        width: 100%;
    }

    body {
        padding: 12px;
    }
}
</style>
</head>

<body>

<a href="/">← Back to Dashboard</a>

<div class="chat">

    <h1>✧ NEXORA AI Engine</h1>
    <p>Your Enterprise AI Assistant</p>

    <div id="messages">
        <p>🤖 Welcome! I am NEXORA AI Assistant.</p>
    </div>

    <div class="input-area">

        <input
            id="question"
            placeholder="Ask NEXORA AI something..."
        >

        <button onclick="sendMessage()">Send</button>

    </div>

</div>

<script>

async function sendMessage() {

    const input = document.getElementById("question");
    const message = input.value.trim();

    if (!message) return;

    const box = document.getElementById("messages");

    const userText = document.createElement("p");
    userText.textContent = "👤 You: " + message;
    box.appendChild(userText);

    input.value = "";

    const aiText = document.createElement("p");
    aiText.textContent = "🤖 NEXORA AI: Thinking...";
    box.appendChild(aiText);

    try {

        const response = await fetch("/chat", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({message: message})
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.reply || "AI connection failed");
        }

        aiText.textContent = "🤖 NEXORA AI: " + data.reply;

    } catch (error) {

        aiText.textContent = "Error: " + error.message;
    }

    box.scrollTop = box.scrollHeight;
}

document.getElementById("question")
.addEventListener("keydown", function(event) {

    if (event.key === "Enter") {
        sendMessage();
    }

});

</script>

</body>
</html>
""")


# ==========================================
# NEXORA AI HIGH THREAT TEST
# ==========================================

@app.route("/test-high-threat")
def test_high_threat():

    activity = "Unauthorized access detected"

    log = record_activity(activity)

    explanation = explain_threat(activity)

    return jsonify({
        "message": "HIGH Threat Test Created",
        "log": log,
        "explanation": explanation
    })

# ==========================================
# NEXORA AI MEDIUM THREAT TEST
# ==========================================

@app.route("/test-medium-threat")
def test_medium_threat():

    activity = "Multiple failed login attempts detected"

    log = record_activity(activity)

    explanation = explain_threat(activity)

    return jsonify({
        "message": "MEDIUM Threat Test Created",
        "log": log,
        "explanation": explanation
    })



# ==========================================
# NEXORA AI - SAFE EMAIL INTEGRATION
# Gmail SMTP uses an App Password from Windows environment variables.
# No Gmail password or App Password is stored in this source file/database.
# ==========================================

def _send_nexora_email(subject, body, recipient=None):
    sender = os.environ.get("NEXORA_EMAIL_ADDRESS", "").strip()
    app_password = os.environ.get("NEXORA_EMAIL_APP_PASSWORD", "").replace(" ", "").strip()
    receiver = (recipient or os.environ.get("NEXORA_EMAIL_RECEIVER", sender)).strip()

    if not sender or not app_password or not receiver:
        raise ValueError("Email settings are incomplete. Configure NEXORA_EMAIL_ADDRESS, NEXORA_EMAIL_APP_PASSWORD and NEXORA_EMAIL_RECEIVER in Windows environment variables.")

    message = EmailMessage()
    message["From"] = sender
    message["To"] = receiver
    message["Subject"] = subject
    message.set_content(body)

    context = ssl.create_default_context()
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=15) as server:
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()
        server.login(sender, app_password)
        server.send_message(message)

    return receiver


@app.route("/email-settings")
def email_settings():
    sender = os.environ.get("NEXORA_EMAIL_ADDRESS", "").strip()
    receiver = os.environ.get("NEXORA_EMAIL_RECEIVER", sender).strip()
    configured = bool(sender and os.environ.get("NEXORA_EMAIL_APP_PASSWORD") and receiver)
    return render_template_string(r"""
    <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>NEXORA AI - Email Integration</title><style>
    *{box-sizing:border-box}body{margin:0;padding:28px;background:#080d18;color:#eaf4ff;font-family:Arial,sans-serif}
    .wrap{max-width:850px;margin:auto}.top{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center}
    h1{color:#42d9ff}.panel{background:#111b2e;border:1px solid #263b58;border-radius:13px;padding:22px;margin-top:18px}
    .muted{color:#9bb3ca;font-size:14px;line-height:1.65}.status{font-weight:bold;color:#4be39a}.missing{color:#ffbd4a}
    button{background:#00c9f0;color:#06111e;border:0;border-radius:8px;padding:12px 18px;font-weight:bold;cursor:pointer}
    button:disabled{opacity:.5;cursor:wait}a{color:#42d9ff}
    </style></head><body><div class="wrap">
    <div class="top"><div><h1>✉️ Email Integration</h1><div class="muted">Secure Gmail SMTP connection for NEXORA AI</div></div><a href="/">← Back to Dashboard</a></div>
    <div class="panel"><h3>Connection status</h3>
    {% if configured %}<p class="status">● Email settings detected</p>{% else %}<p class="missing">● Email settings not configured yet</p>{% endif %}
    <p class="muted">Sender: {{ sender or 'Not configured' }}<br>Receiver: {{ receiver or 'Not configured' }}<br>App Password: {% if configured %}Saved in Windows environment (hidden){% else %}Not detected{% endif %}</p>
    <p class="muted">For privacy, NEXORA AI never displays or stores your Gmail App Password in its code or database. Configure these Windows user environment variables, then close and reopen PowerShell/VS Code:</p>
    <ol class="muted"><li><b>NEXORA_EMAIL_ADDRESS</b> = your second Gmail address</li><li><b>NEXORA_EMAIL_RECEIVER</b> = the same second Gmail address</li><li><b>NEXORA_EMAIL_APP_PASSWORD</b> = your 16-character Google App Password</li></ol>
    <p class="muted">Windows steps: Start menu → search “Edit environment variables for your account” → Environment Variables → User variables → New. Add each variable separately. Do not paste the App Password into this page or send it to anyone.</p>
    </div>
    <div class="panel"><h3>Test Email</h3><p class="muted">A test message will be sent only when you press the button. NEXORA AI will not send email automatically without your explicit setup and action.</p>
    <button id="testBtn" onclick="sendTest()">Send Test Email</button><p id="result" class="muted" aria-live="polite"></p></div>
    <div class="panel"><b>Safety notes</b><p class="muted">Uses Gmail SMTP over encrypted TLS. The App Password is read from Windows environment variables at runtime. This feature does not access your personal Gmail account unless you configure that address yourself.</p></div>
    </div><script>
    async function sendTest(){const b=document.getElementById('testBtn'),r=document.getElementById('result');b.disabled=true;r.textContent='Sending test email…';
    try{const response=await fetch('/api/email-test',{method:'POST',headers:{'Content-Type':'application/json'}});const data=await response.json();if(!response.ok)throw new Error(data.error||'Email test failed');r.textContent='✓ Test email sent to '+data.receiver+'. Check Inbox and Spam.';}
    catch(e){r.textContent='Email not sent: '+e.message;}finally{b.disabled=false;}}
    </script></body></html>
    """, sender=sender, receiver=receiver, configured=configured)


@app.route("/api/email-test", methods=["POST"])
def api_email_test():
    try:
        receiver = _send_nexora_email(
            "NEXORA AI - Email Integration Test",
            "This is a test email from NEXORA AI. Your Gmail SMTP connection is working.\n\nNo files or security settings were changed."
        )
        return jsonify({"success": True, "receiver": receiver})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except (smtplib.SMTPException, OSError) as exc:
        app.logger.warning("NEXORA email test failed: %s", type(exc).__name__)
        return jsonify({"error": "Gmail could not send the test message. Check the email address, App Password, 2-Step Verification and internet connection."}), 502
    except Exception:
        app.logger.exception("Unexpected NEXORA email test failure")
        return jsonify({"error": "Unexpected email error. Check the server console; the App Password is not shown."}), 500


# ==========================================
# NEXORA AI - SAFE PROJECT SOURCE SCANNER
# Read-only scan limited to this project folder.
# ==========================================

_SCAN_EXTENSIONS = {".py", ".js", ".html", ".css", ".json", ".txt", ".yml", ".yaml", ".toml", ".ini"}
_SCAN_SKIP_DIRS = {".git", ".venv", "venv", "env", "__pycache__", "node_modules", "instance", "dist", "build"}
_SCAN_SKIP_NAMES = {".env", ".env.local", ".env.production"}
_SCAN_MAX_FILES = 200
_SCAN_MAX_FILE_BYTES = 512 * 1024
_SCAN_MAX_TOTAL_BYTES = 20 * 1024 * 1024

# Patterns are assembled in parts so this scanner does not report its own
# detection rules as findings when it scans this application source.
_SCAN_RULES = [
    ("HIGH", "Possible hard-coded secret or credential", re.compile(
        r"(?i)\b(?:password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token)\b\s*[:=]\s*['\"]([^'\"]{6,})['\"]")),
    ("MEDIUM", "Dynamic code execution pattern", re.compile("ev" + r"al\s*\(")),
    ("MEDIUM", "Dynamic code execution pattern", re.compile("ex" + r"ec\s*\(")),
    ("MEDIUM", "Shell command execution with shell=True", re.compile(r"(?i)subprocess\.[A-Za-z_]+\s*\([\s\S]{0,300}?shell\s*=\s*True")),
    ("MEDIUM", "Potential unsafe pickle deserialization", re.compile(r"pickle\s*\.\s*loads?\s*\(")),
    ("MEDIUM", "Direct operating-system shell command", re.compile(r"os\s*\.\s*system\s*\(")),
]


def _run_project_security_scan():
    """Read-only, bounded source scan. Never follows symlinks or reads secret/db files."""
    project_root = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
    findings = []
    files_checked = 0
    bytes_read = 0
    skipped_files = 0
    stop_reason = None

    for current_dir, dir_names, file_names in os.walk(project_root, topdown=True, followlinks=False):
        # Do not traverse excluded folders or symlinked directories.
        safe_dirs = []
        for dirname in dir_names:
            full_dir = os.path.join(current_dir, dirname)
            if dirname in _SCAN_SKIP_DIRS or os.path.islink(full_dir):
                continue
            real_dir = os.path.realpath(full_dir)
            try:
                if os.path.commonpath([project_root, real_dir]) == project_root:
                    safe_dirs.append(dirname)
            except ValueError:
                continue
        dir_names[:] = safe_dirs

        for filename in file_names:
            full_path = os.path.join(current_dir, filename)
            if os.path.islink(full_path) or filename.lower() in _SCAN_SKIP_NAMES:
                skipped_files += 1
                continue
            if os.path.splitext(filename)[1].lower() not in _SCAN_EXTENSIONS:
                continue
            if filename.lower().endswith((".pem", ".key", ".crt", ".cer")):
                skipped_files += 1
                continue
            try:
                real_path = os.path.realpath(full_path)
                if os.path.commonpath([project_root, real_path]) != project_root:
                    skipped_files += 1
                    continue
                size = os.path.getsize(full_path)
                if size > _SCAN_MAX_FILE_BYTES:
                    skipped_files += 1
                    continue
                if files_checked >= _SCAN_MAX_FILES or bytes_read + size > _SCAN_MAX_TOTAL_BYTES:
                    stop_reason = "Safety limit reached; remaining files were not scanned."
                    break
                with open(full_path, "r", encoding="utf-8", errors="replace") as handle:
                    content = handle.read(_SCAN_MAX_FILE_BYTES + 1)
                files_checked += 1
                bytes_read += len(content.encode("utf-8", errors="ignore"))
                relative_path = os.path.relpath(full_path, project_root).replace(os.sep, "/")
                for line_number, line in enumerate(content.splitlines(), start=1):
                    for severity, reason, pattern in _SCAN_RULES:
                        match = pattern.search(line)
                        if match:
                            # Never expose matched credential/token values.
                            findings.append({
                                "severity": severity,
                                "file": relative_path,
                                "line": line_number,
                                "reason": reason
                            })
                            break
                    if len(findings) >= 100:
                        stop_reason = "Finding limit reached; scan stopped safely."
                        break
                if len(findings) >= 100:
                    break
            except (OSError, PermissionError):
                skipped_files += 1
                continue
        if stop_reason:
            break

    severity = "LOW"
    if any(item["severity"] == "HIGH" for item in findings):
        severity = "HIGH"
    elif any(item["severity"] == "MEDIUM" for item in findings):
        severity = "MEDIUM"

    return {
        "scope": "NEXORA_AI project folder only",
        "files_checked": files_checked,
        "findings_count": len(findings),
        "severity": severity,
        "findings": findings,
        "skipped_files": skipped_files,
        "stop_reason": stop_reason,
        "read_only": True,
        "note": "Pattern-based source-code check only. This is not antivirus software and findings require manual review. No files were changed or deleted."
    }


@app.route("/api/security-scan", methods=["POST"])
def api_security_scan():
    try:
        return jsonify(_run_project_security_scan())
    except Exception:
        app.logger.exception("Project security scan failed")
        return jsonify({"error": "Scan could not be completed. No files were intentionally changed."}), 500


@app.route("/security-scan")
def security_scan_page():
    return render_template_string(r"""
    <!DOCTYPE html>
    <html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>NEXORA AI - Automatic Security Scanner</title>
    <style>
      *{box-sizing:border-box}body{margin:0;background:#080d18;color:#eaf4ff;font-family:Arial,sans-serif;padding:28px}
      .wrap{max-width:1100px;margin:auto}.top{display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap}
      h1{color:#42d9ff;margin:0 0 8px}.muted{color:#9bb3ca;font-size:13px;line-height:1.6}
      .panel,.stat{background:#111b2e;border:1px solid #263b58;border-radius:13px;padding:20px;margin-top:18px}
      .stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}.stat strong{display:block;font-size:27px;margin-top:8px}
      button{background:#00c9f0;color:#06111e;border:0;border-radius:8px;padding:12px 18px;font-weight:bold;cursor:pointer}
      button.secondary{background:#263b58;color:#eaf4ff}.status{font-weight:bold;color:#42d9ff}.finding{padding:13px;border-bottom:1px solid #263b58;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
      .HIGH{color:#ff6262}.MEDIUM{color:#ffbd4a}.LOW{color:#42d9ff}.safe{color:#4be39a}
      .actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:15px}
      @media(max-width:650px){body{padding:14px}.stats{grid-template-columns:1fr}}
    </style></head><body><div class="wrap">
      <div class="top"><div><h1>🛡️ Automatic Security Scanner</h1><div class="muted">Read-only source inspection • NEXORA_AI project folder only</div></div><a href="/" style="color:#42d9ff">← Back to Dashboard</a></div>
      <div class="panel"><b>Safety protection enabled</b><p class="muted">This scanner reads selected code/config files only. It skips databases, environment files, keys, virtual environments and large files. It never edits, moves or deletes anything. It does not scan the rest of your laptop.</p>
        <div class="actions"><button id="scanBtn" onclick="runScan()">🔍 SCAN NOW</button><button class="secondary" id="autoBtn" onclick="toggleAuto()">Enable Auto Scan (5 min)</button><span class="status" id="status">Ready</span></div>
        <p class="muted" id="autoNote">Automatic scans run only while this scanner page remains open.</p>
      </div>
      <div class="stats"><div class="stat"><span class="muted">Files Checked</span><strong id="files">—</strong></div><div class="stat"><span class="muted">Potential Issues</span><strong id="issues">—</strong></div><div class="stat"><span class="muted">Overall Level</span><strong id="level">—</strong></div></div>
      <div class="panel"><h3>Scan Results</h3><div class="muted" id="summary">Run a scan to view results.</div><div id="results" style="margin-top:12px"></div></div>
      <p class="muted">Important: This is a basic pattern-based code review, not a full antivirus or malware detector. A match may be a false positive and should be reviewed manually.</p>
    </div><script>
      let autoTimer=null, scanning=false;
      async function runScan(){if(scanning)return;scanning=true;const b=document.getElementById('scanBtn');b.disabled=true;document.getElementById('status').textContent='Scanning project files…';
        try{const r=await fetch('/api/security-scan',{method:'POST',headers:{'Content-Type':'application/json'}});const d=await r.json();if(!r.ok)throw new Error(d.error||'Scan failed');
          document.getElementById('files').textContent=d.files_checked;document.getElementById('issues').textContent=d.findings_count;
          const lev=document.getElementById('level');lev.textContent=d.severity;lev.className=d.severity;
          document.getElementById('summary').textContent=`Scope: ${d.scope} • Skipped: ${d.skipped_files} • ${d.stop_reason||'Scan completed.'}`;
          const box=document.getElementById('results');box.innerHTML='';
          if(!d.findings.length){box.innerHTML='<div class="safe">✓ No matching risky patterns found in the files checked.</div>'}
          else{d.findings.forEach(f=>{const row=document.createElement('div');row.className='finding';const left=document.createElement('span');left.textContent=`${f.file} : line ${f.line} — ${f.reason}`;const right=document.createElement('b');right.className=f.severity;right.textContent=f.severity;row.append(left,right);box.appendChild(row)})}
          document.getElementById('status').textContent='Last scan completed';
        }catch(e){document.getElementById('status').textContent='Scan error: '+e.message}
        finally{scanning=false;b.disabled=false;}}
      function toggleAuto(){const b=document.getElementById('autoBtn');if(autoTimer){clearInterval(autoTimer);autoTimer=null;b.textContent='Enable Auto Scan (5 min)';document.getElementById('autoNote').textContent='Automatic scanning is off.';}
        else{runScan();autoTimer=setInterval(runScan,300000);b.textContent='Disable Auto Scan';document.getElementById('autoNote').textContent='Auto scan enabled: every 5 minutes while this page stays open.';}}
    </script></body></html>
    """)

# ==========================================
# START NEXORA AI
# ==========================================

if __name__ == "__main__":
    app.run(debug=True)