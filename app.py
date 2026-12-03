from flask import Flask, render_template, redirect, url_for, request
import sqlite3
import os
from werkzeug.utils import secure_filename
from scanner.file_scanner import scan_directory, scan_file
from database.db import save_incident, initialize_database

app = Flask(__name__)
initialize_database()
DB_NAME = "database/incidents.db"
UPLOAD_FOLDER = "uploads"
ALLOWED_EXTENSIONS = {"txt", "csv", "log"}

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024


@app.route("/")
def dashboard():
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("SELECT COUNT(*) FROM incidents")
    total_incidents = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(DISTINCT filename) FROM incidents")
    suspicious_files = cursor.fetchone()[0]

    cursor.execute("""
        SELECT filename, data_type, masked_value, timestamp
        FROM incidents
        ORDER BY id DESC
    """)
    incidents = cursor.fetchall()
    connection.close()

    return render_template(
        "index.html",
        total_incidents=total_incidents,
        suspicious_files=suspicious_files,
        incidents=incidents
    )

@app.route("/reset", methods=["POST"])
def reset_incidents():
    password = request.form.get("password", "")
    reset_password = os.environ.get("RESET_PASSWORD")

    if not reset_password or password != reset_password:
        return "Unauthorized", 403

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()
    cursor.execute("DELETE FROM incidents")
    connection.commit()
    connection.close()

    return redirect(url_for("dashboard"))
@app.route("/scan")
def scan():
    results = scan_directory(UPLOAD_FOLDER)

    for result in results:
        save_incident(
            result["file"],
            result["type"],
            result["masked_value"]
        )

    return redirect(url_for("dashboard"))


@app.route("/upload", methods=["POST"])
def upload():
    file = request.files.get("file")

    if not file or not file.filename:
        return "Please select a file.", 400

    filename = secure_filename(file.filename)

    if "." not in filename:
        return "Invalid file type.", 400

    extension = filename.rsplit(".", 1)[1].lower()

    if extension not in ALLOWED_EXTENSIONS:
        return "Only TXT, CSV and LOG files are allowed.", 400

    os.makedirs(UPLOAD_FOLDER, exist_ok=True)

    file_path = os.path.join(UPLOAD_FOLDER, filename)
    file.save(file_path)

    results = scan_file(file_path)

    for result in results:
        save_incident(
            result["file"],
            result["type"],
            result["masked_value"]
        )

    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    app.run(debug=False)
