import sqlite3
from datetime import datetime

DB_NAME = "database/incidents.db"


def initialize_database():
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("PRAGMA table_info(incidents)")
    columns = [column[1] for column in cursor.fetchall()]

    if not columns:
        cursor.execute("""
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                filename TEXT NOT NULL,
                data_type TEXT NOT NULL,
                masked_value TEXT,
                timestamp TEXT NOT NULL
            )
        """)
    elif "session_id" not in columns:
        cursor.execute("ALTER TABLE incidents RENAME TO incidents_old")

        cursor.execute("""
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                filename TEXT NOT NULL,
                data_type TEXT NOT NULL,
                masked_value TEXT,
                timestamp TEXT NOT NULL
            )
        """)

        cursor.execute("""
            INSERT INTO incidents
            (session_id, filename, data_type, masked_value, timestamp)
            SELECT 'legacy', filename, data_type, masked_value, timestamp
            FROM incidents_old
        """)

        cursor.execute("DROP TABLE incidents_old")

    connection.commit()
    connection.close()


def save_incident(session_id, filename, data_type, masked_value):
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id FROM incidents
        WHERE session_id = ? AND filename = ?
        AND data_type = ? AND masked_value = ?
    """, (session_id, filename, data_type, masked_value))

    if cursor.fetchone() is None:
        cursor.execute("""
            INSERT INTO incidents
            (session_id, filename, data_type, masked_value, timestamp)
            VALUES (?, ?, ?, ?, ?)
        """, (
            session_id,
            filename,
            data_type,
            masked_value,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

    connection.commit()
    connection.close()
