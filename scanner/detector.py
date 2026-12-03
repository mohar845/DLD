import re

PATTERNS = {
    "EMAIL": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',

    "PHONE": r'(?<!\d)(?:\+91[- ]?)?[6-9]\d{9}(?!\d)',

    "AADHAAR": r'(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)',

    "CARD": r'(?<!\d)(?:\d[ -]?){15}\d(?!\d)'
}


def detect_sensitive_data(text):

    findings = []

    for data_type, pattern in PATTERNS.items():

        matches = re.finditer(pattern, text)

        for match in matches:

            value = match.group()

            masked = "*" * max(0, len(value) - 4) + value[-4:]

            findings.append({
                "type": data_type,
                "masked_value": masked,
                "position": match.start()
            })

    return findings