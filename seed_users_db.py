"""
Kactus - Users table seed
============================
Creates the users table backing signup/login. Plaintext passwords by
design for this CTF (the vulnerability being taught is JWT forgery
via the leaked signing secret, not credential storage) - deliberately
NOT representative of real-world best practice.

Usage:
    python3 seed_users_db.py
"""

import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "users.db")


def main():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
        print(f"[*] Removed existing {DB_PATH}")

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        )
    """)
    print("[+] Created users table")

    conn.commit()
    conn.close()
    print("[*] Done. Table is empty - players sign up themselves.")


if __name__ == "__main__":
    main()
