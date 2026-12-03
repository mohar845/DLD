import sqlite3

connection = sqlite3.connect("database/incidents.db")

cursor = connection.cursor()

cursor.execute("SELECT * FROM incidents")

records = cursor.fetchall()

print("\n===== DATA LEAK INCIDENT REPORT =====\n")

for record in records:
    print(record)

connection.close()