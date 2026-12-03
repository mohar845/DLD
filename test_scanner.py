from scanner.file_scanner import scan_directory
from database.db import initialize_database, save_incident

initialize_database()

results = scan_directory("uploads")

if results:
    print("\n[!] SENSITIVE DATA DETECTED\n")

    for result in results:
        print(result)

        save_incident(
            result["file"],
            result["type"],
            result["masked_value"]
        )

    print("\n[+] Incidents saved to database.")

else:
    print("[+] No sensitive data detected.")