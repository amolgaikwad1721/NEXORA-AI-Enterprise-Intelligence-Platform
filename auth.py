
import sqlite3
import hashlib
import os
import secrets
import hmac

DATABASE = "nexora_auth.db"


def get_connection():
    return sqlite3.connect(DATABASE)


def create_users_table():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


# New passwords use an individual random salt.
# Old passwords remain verifiable for backward compatibility.
def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200000
    )

    return "pbkdf2_sha256$" + salt.hex() + "$" + password_hash.hex()


def verify_password(password, stored_hash):
    # New secure hash format
    if stored_hash.startswith("pbkdf2_sha256$"):
        try:
            _, salt_hex, expected_hash = stored_hash.split("$")
            salt = bytes.fromhex(salt_hex)

            actual_hash = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt,
                200000
            ).hex()

            return hmac.compare_digest(actual_hash, expected_hash)

        except (ValueError, TypeError):
            return False

    # Legacy hash format: retain existing Admin login.
    legacy_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        b"NEXORA_AI_AUTH_SALT",
        200000
    ).hex()

    return hmac.compare_digest(legacy_hash, stored_hash)


def create_user(username, password, role="Admin"):
    username = username.strip()

    if not username or not password:
        return False, "Username and password are required."

    if len(password) < 8:
        return False, "Password must contain at least 8 characters."

    if role not in ("Admin", "Security Analyst", "Viewer"):
        return False, "Invalid role."

    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, hash_password(password), role)
        )

        conn.commit()
        return True, "User created successfully."

    except sqlite3.IntegrityError:
        return False, "Username already exists."

    finally:
        conn.close()


def verify_user(username, password):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username.strip(),)
    )

    user = cursor.fetchone()
    conn.close()

    if not user:
        return None

    if not verify_password(password, user[2]):
        return None

    # Upgrade legacy hash after successful login.
    if not user[2].startswith("pbkdf2_sha256$"):
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(password), user[0])
        )

        conn.commit()
        conn.close()

    return {
        "id": user[0],
        "username": user[1],
        "role": user[3]
    }


def admin_exists():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM users WHERE role = 'Admin'")
    count = cursor.fetchone()[0]

    conn.close()
    return count > 0


def get_all_users():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, username, role, created_at
        FROM users
        ORDER BY id DESC
    """)

    users = cursor.fetchall()
    conn.close()

    return [
        {
            "id": user[0],
            "username": user[1],
            "role": user[2],
            "created_at": user[3]
        }
        for user in users
    ]


def delete_user(user_id, current_user_id):

    if int(user_id) == int(current_user_id):
        return False, "You cannot delete your own account."

    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            "SELECT role FROM users WHERE id = ?",
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:
            return False, "User not found."

        if user[0] == "Admin":
            cursor.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'Admin'"
            )

            admin_count = cursor.fetchone()[0]

            if admin_count <= 1:
                return False, "Cannot delete the last Admin."

        cursor.execute(
            "DELETE FROM users WHERE id = ?",
            (user_id,)
        )

        conn.commit()
        return True, "User deleted successfully."

    finally:
        conn.close()


create_users_table()
