from pathlib import Path
from scanner.detector import detect_sensitive_data

SUPPORTED_EXTENSIONS = {".txt", ".csv", ".log"}


def scan_file(file_path):

    path = Path(file_path)

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return []

    if not path.is_file() or path.is_symlink():
        return []

    if path.stat().st_size > 5 * 1024 * 1024:
        return []

    try:
        content = path.read_text(
            encoding="utf-8",
            errors="replace"
        )

        findings = detect_sensitive_data(content)

        results = []

        for finding in findings:
            results.append({
                "file": path.name,
                "type": finding["type"],
                "masked_value": finding["masked_value"]
            })

        return results

    except OSError as error:
        print(f"Could not scan {path.name}: {error}")
        return []


def scan_directory(directory):

    results = []

    for path in Path(directory).rglob("*"):

        if path.is_symlink():
            continue

        if path.is_file():
            results.extend(scan_file(path))

    return results