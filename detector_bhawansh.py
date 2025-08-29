import pandas as pd
import re
import sys
import os

# Regex patterns for PII
PII_PATTERNS = {
    "email": re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),
    "phone": re.compile(r'\b(?:\+91[-\s]?)?[6-9]\d{9}\b'),
    "pincode": re.compile(r'\b\d{6}\b'),
    "aadhaar": re.compile(r'\b\d{12}\b'),
    "passport": re.compile(r'\b[A-PR-WYa-pr-wy][1-9]\d{6}\b'),
    "upi": re.compile(r'\b[\w.-]+@[\w.-]+\b'),
    # Generic names (very basic heuristic – for demo)
    "name": re.compile(r'\b([A-Z][a-z]+ [A-Z][a-z]+)\b'),
    # Addresses (basic pattern for street, road, nagar, etc.)
    "address": re.compile(r'\b\d{1,3}\s+\w+(?:\s+(Street|St|Road|Rd|Nagar|Colony|Block))\b', re.IGNORECASE),
}

def redact_pii(text):
    if not isinstance(text, str):
        return text
    for label, pattern in PII_PATTERNS.items():
        text = pattern.sub("[REDACTED]", text)
    return text

def main(input_file):
    # Load CSV
    df = pd.read_csv(input_file)

    # Redact all text fields
    for col in df.columns:
        df[col] = df[col].astype(str).apply(redact_pii)

    # Save redacted output
    output_file = "redacted_output_deepak.csv"
    df.to_csv(output_file, index=False)
    print(f"[+] Redacted file saved as {output_file}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_deepak.py <input_csv>")
        sys.exit(1)
    input_file = sys.argv[1]
    main(input_file)
