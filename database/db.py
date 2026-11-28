
import sqlite3
import json
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "traffic.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def initialize_database():

    with get_connection() as conn:

        # Main analysis sessions
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                capture_type TEXT,
                total_packets INTEGER,
                total_bytes INTEGER,
                duration REAL,
                average_mbps REAL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Application statistics
        conn.execute("""
            CREATE TABLE IF NOT EXISTS application_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                application TEXT,
                packets INTEGER,
                bytes INTEGER,
                percentage REAL,
                FOREIGN KEY(session_id) REFERENCES sessions(id)
            )
        """)

        # Protocol statistics
        conn.execute("""
            CREATE TABLE IF NOT EXISTS protocol_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                protocol TEXT,
                packets INTEGER,
                bytes INTEGER,
                percentage REAL,
                FOREIGN KEY(session_id) REFERENCES sessions(id)
            )
        """)

        # Host statistics
        conn.execute("""
            CREATE TABLE IF NOT EXISTS host_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                ip TEXT,
                sent_packets INTEGER,
                received_packets INTEGER,
                sent_bytes INTEGER,
                received_bytes INTEGER,
                FOREIGN KEY(session_id) REFERENCES sessions(id)
            )
        """)

        # Host-to-host conversations
        conn.execute("""
            CREATE TABLE IF NOT EXISTS conversations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                source_ip TEXT,
                destination_ip TEXT,
                packets INTEGER,
                bytes INTEGER,
                applications TEXT,
                FOREIGN KEY(session_id) REFERENCES sessions(id)
            )
        """)

    print("Database initialized successfully!")


def decode_applications(value):
    """
    Convert stored JSON application data into a Python list.
    Supports both new JSON records and older plain-text records.
    """

    if not value:
        return []

    try:
        decoded = json.loads(value)

        if isinstance(decoded, list):
            return decoded

        if isinstance(decoded, str):
            return [decoded] if decoded else []

        return []

    except (json.JSONDecodeError, TypeError):
        return [value]


def save_analysis(
    filename,
    capture_type,
    bandwidth,
    hosts,
    protocols
):

    with get_connection() as conn:

        cursor = conn.execute("""
            INSERT INTO sessions
            (filename, capture_type, total_packets,
             total_bytes, duration, average_mbps)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            filename,
            capture_type,
            bandwidth.get("total_packets", 0),
            bandwidth["total_bytes"],
            bandwidth["duration_seconds"],
            bandwidth["average_mbps"]
        ))

        session_id = cursor.lastrowid

        # Save application statistics
        for app, stats in bandwidth["applications"].items():

            conn.execute("""
                INSERT INTO application_stats
                (session_id, application, packets, bytes, percentage)
                VALUES (?, ?, ?, ?, ?)
            """, (
                session_id,
                app,
                stats["packets"],
                stats["bytes"],
                stats["percentage"]
            ))

        # Save protocol statistics
        for protocol, stats in protocols.items():

            conn.execute("""
                INSERT INTO protocol_stats
                (session_id, protocol, packets, bytes, percentage)
                VALUES (?, ?, ?, ?, ?)
            """, (
                session_id,
                protocol,
                stats["packets"],
                stats["bytes"],
                stats["percentage"]
            ))

        # Save host statistics
        for host in hosts["all_hosts"]:

            conn.execute("""
                INSERT INTO host_stats
                (session_id, ip, sent_packets,
                 received_packets, sent_bytes, received_bytes)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                session_id,
                host["ip"],
                host["sent_packets"],
                host["received_packets"],
                host["sent_bytes"],
                host["received_bytes"]
            ))

        # Save host-to-host conversations
        for conversation in hosts["conversations"]:

            applications = conversation["applications"]

            # Ensure applications are stored as a JSON list
            if isinstance(applications, str):
                applications = [applications]

            conn.execute("""
                INSERT INTO conversations
                (session_id, source_ip, destination_ip,
                 packets, bytes, applications)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                session_id,
                conversation["source"],
                conversation["destination"],
                conversation["packets"],
                conversation["bytes"],
                json.dumps(applications)
            ))

        return session_id


def get_history():

    with get_connection() as conn:

        rows = conn.execute("""
            SELECT * FROM sessions
            ORDER BY id DESC
        """).fetchall()

        return [dict(row) for row in rows]


def get_session(session_id):

    with get_connection() as conn:

        session = conn.execute("""
            SELECT * FROM sessions
            WHERE id = ?
        """, (session_id,)).fetchone()

        if not session:
            return None

        applications = conn.execute("""
            SELECT * FROM application_stats
            WHERE session_id = ?
        """, (session_id,)).fetchall()

        protocols = conn.execute("""
            SELECT * FROM protocol_stats
            WHERE session_id = ?
        """, (session_id,)).fetchall()

        hosts = conn.execute("""
            SELECT * FROM host_stats
            WHERE session_id = ?
        """, (session_id,)).fetchall()

        conversations = conn.execute("""
            SELECT * FROM conversations
            WHERE session_id = ?
        """, (session_id,)).fetchall()

        # Convert conversation rows into dictionaries
        conversation_list = []

        for row in conversations:

            conversation = dict(row)

            # Decode JSON into a proper Python list
            conversation["applications"] = decode_applications(
                conversation["applications"]
            )

            conversation_list.append(conversation)

        return {
            "session": dict(session),
            "applications": [dict(row) for row in applications],
            "protocols": [dict(row) for row in protocols],
            "hosts": [dict(row) for row in hosts],
            "conversations": conversation_list
        }


if __name__ == "__main__":
    initialize_database()
