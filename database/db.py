import sqlite3
from datetime import datetime

DB_NAME = "database/incidents.db"

def initialize_database():
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            data_type TEXT NOT NULL,
            masked_value TEXT,
            timestamp TEXT NOT NULL,
            UNIQUE(filename, data_type, masked_value)
        )
    """)

    connection.commit()
    connection.close()


def save_incident(filename, data_type, masked_value):
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id FROM incidents
        WHERE filename = ? AND data_type = ? AND masked_value = ?
    """, (filename, data_type, masked_value))

    existing = cursor.fetchone()

    if existing is None:
        cursor.execute("""
            INSERT INTO incidents
            (filename, data_type, masked_value, timestamp)
            VALUES (?, ?, ?, ?)
        """, (
            filename,
            data_type,
            masked_value,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

    connection.commit()
    connection.close()