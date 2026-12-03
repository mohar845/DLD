
from flask import Flask, render_template, redirect, url_for, request, session
import sqlite3
import os
import uuid
import secrets
import shutil

from werkzeug.utils import secure_filename
from scanner.file_scanner import scan_directory, scan_file
from database.db import save_incident, initialize_database

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

DB_NAME = "database/incidents.db"
UPLOAD_FOLDER = "uploads"
ALLOWED_EXTENSIONS = {"txt", "csv", "log"}

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

initialize_database()


def get_session_id():
    if "visitor_id" not in session:
        session["visitor_id"] = str(uuid.uuid4())
    return session["visitor_id"]


def get_visitor_folder():
    folder = os.path.join(UPLOAD_FOLDER, get_session_id())
    os.makedirs(folder, exist_ok=True)
    return folder


@app.route("/")
def dashboard():
    session_id = get_session_id()

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute(
        "SELECT COUNT(*) FROM incidents WHERE session_id = ?",
        (session_id,)
    )
    total_incidents = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(DISTINCT filename) FROM incidents WHERE session_id = ?",
        (session_id,)
    )
    suspicious_files = cursor.fetchone()[0]

    cursor.execute("""
        SELECT filename, data_type, masked_value, timestamp
        FROM incidents
        WHERE session_id = ?
        ORDER BY id DESC
    """, (session_id,))

    incidents = cursor.fetchall()
    connection.close()

    return render_template(
        "index.html",
        total_incidents=total_incidents,
        suspicious_files=suspicious_files,
        incidents=incidents
    )


@app.route("/scan")
def scan():
    session_id = get_session_id()
    folder = get_visitor_folder()

    results = scan_directory(folder)

    for result in results:
        save_incident(
            session_id,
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

    session_id = get_session_id()
    folder = get_visitor_folder()
    file_path = os.path.join(folder, filename)

    file.save(file_path)

    results = scan_file(file_path)

    for result in results:
        save_incident(
            session_id,
            result["file"],
            result["type"],
            result["masked_value"]
        )

    return redirect(url_for("dashboard"))


@app.route("/reset", methods=["POST"])
def reset_incidents():
    session_id = get_session_id()

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute(
        "DELETE FROM incidents WHERE session_id = ?",
        (session_id,)
    )

    connection.commit()
    connection.close()

    folder = os.path.join(UPLOAD_FOLDER, session_id)
    shutil.rmtree(folder, ignore_errors=True)

    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    app.run(debug=False)
