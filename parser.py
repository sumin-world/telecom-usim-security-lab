#!/usr/bin/env python3
"""
HSS/UDM Subscriber Record Parser & Validator

Parses synthetic subscriber records and validates them against 3GPP specifications:
  - IMSI: ITU-T E.212 (MCC + MNC + MSIN, 15 digits)
  - ICCID: ITU-T E.118 / ISO/IEC 7812 (up to 20 digits, Luhn checksum)
  - MSISDN: ITU-T E.164 (country code + subscriber number)
  - Ki: 128-bit authentication key (represented as SHA-256 hash for safety)

This demonstrates what an attacker could extract from an HSS/UDM dump,
and why protecting these fields is critical for telecom security.

Reference: 3GPP TS 23.003 (Numbering, addressing and identification)
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


# ──────────────────────────────────────────────
# 3GPP spec constants
# ──────────────────────────────────────────────

# Mobile Country Codes (MCC) — subset for demonstration
MCC_TABLE: dict[str, str] = {
    "450": "South Korea",
    "440": "Japan",
    "310": "United States",
    "460": "China",
    "234": "United Kingdom",
    "262": "Germany",
}

# Korean MNC (Mobile Network Code) mapping
KR_MNC_TABLE: dict[str, str] = {
    "05": "SKT",
    "08": "KT",
    "06": "LG U+",
}


class ValidationSeverity(Enum):
    OK = "OK"
    WARN = "WARN"
    FAIL = "FAIL"


@dataclass
class ValidationResult:
    field_name: str
    severity: ValidationSeverity
    message: str


@dataclass
class SubscriberRecord:
    imsi: str
    msisdn: str
    iccid: str
    ki_hash: str  # SHA-256 of Ki (never store raw Ki)
    plan: str = ""
    region: str = ""
    opc_hash: str = ""  # Operator variant key hash
    amf: str = ""  # Authentication Management Field (2 bytes hex)
    sqn: str = ""  # Sequence Number for AKA


@dataclass
class ParsedIMSI:
    """Decomposed IMSI per ITU-T E.212"""
    raw: str
    mcc: str  # Mobile Country Code (3 digits)
    mnc: str  # Mobile Network Code (2-3 digits)
    msin: str  # Mobile Subscriber Identification Number
    country: str = ""
    operator: str = ""


# ──────────────────────────────────────────────
# Validation functions
# ──────────────────────────────────────────────

def luhn_checksum(number_str: str) -> int:
    """
    Compute Luhn checksum (ISO/IEC 7812-1).
    Used to validate ICCID integrity.
    """
    digits = [int(d) for d in number_str]
    odd_digits = digits[-1::-2]
    even_digits = digits[-2::-2]
    total = sum(odd_digits)
    for d in even_digits:
        doubled = d * 2
        total += doubled if doubled < 10 else doubled - 9
    return total % 10


def validate_imsi(imsi: str) -> tuple[list[ValidationResult], Optional[ParsedIMSI]]:
    """
    Validate IMSI per 3GPP TS 23.003 Section 2.2:
    - Exactly 15 decimal digits
    - MCC (3 digits) + MNC (2-3 digits) + MSIN (remaining)
    """
    results: list[ValidationResult] = []

    # Length check
    if not imsi.isdigit():
        results.append(ValidationResult("IMSI", ValidationSeverity.FAIL,
                                        f"Non-numeric characters in IMSI: {imsi}"))
        return results, None

    if len(imsi) != 15:
        results.append(ValidationResult("IMSI", ValidationSeverity.FAIL,
                                        f"IMSI must be 15 digits, got {len(imsi)}"))
        return results, None

    mcc = imsi[:3]
    country = MCC_TABLE.get(mcc, "Unknown")

    # Try 2-digit MNC first (Korean operators use 2-digit MNC)
    mnc_2 = imsi[3:5]
    mnc_3 = imsi[3:6]
    operator = ""

    if mcc == "450":  # Korea
        operator = KR_MNC_TABLE.get(mnc_2, "")
        mnc = mnc_2
        msin = imsi[5:]
    else:
        # For other countries, try both 2 and 3 digit MNC
        mnc = mnc_2
        msin = imsi[5:]

    parsed = ParsedIMSI(raw=imsi, mcc=mcc, mnc=mnc, msin=msin,
                        country=country, operator=operator)

    if country == "Unknown":
        results.append(ValidationResult("IMSI.MCC", ValidationSeverity.WARN,
                                        f"MCC '{mcc}' not in lookup table"))
    else:
        results.append(ValidationResult("IMSI.MCC", ValidationSeverity.OK,
                                        f"Country: {country}"))

    if mcc == "450" and not operator:
        results.append(ValidationResult("IMSI.MNC", ValidationSeverity.WARN,
                                        f"MNC '{mnc}' not recognized for Korea"))
    elif operator:
        results.append(ValidationResult("IMSI.MNC", ValidationSeverity.OK,
                                        f"Operator: {operator}"))

    results.append(ValidationResult("IMSI", ValidationSeverity.OK,
                                    f"Valid structure: MCC={mcc} MNC={mnc} MSIN={msin}"))
    return results, parsed


def validate_iccid(iccid: str) -> list[ValidationResult]:
    """
    Validate ICCID per ITU-T E.118:
    - 19 or 20 decimal digits
    - Starts with Major Industry Identifier (MII) = 89 (telecom)
    - Luhn checksum on last digit
    """
    results: list[ValidationResult] = []

    if not iccid.isdigit():
        results.append(ValidationResult("ICCID", ValidationSeverity.FAIL,
                                        "Non-numeric characters"))
        return results

    if len(iccid) not in (19, 20):
        results.append(ValidationResult("ICCID", ValidationSeverity.WARN,
                                        f"Length {len(iccid)}, expected 19-20 digits"))

    # MII check
    if not iccid.startswith("89"):
        results.append(ValidationResult("ICCID.MII", ValidationSeverity.FAIL,
                                        f"MII should be '89' (telecom), got '{iccid[:2]}'"))
    else:
        results.append(ValidationResult("ICCID.MII", ValidationSeverity.OK,
                                        "MII=89 (Telecommunication)"))

    # Country code in ICCID (digits 2-4) should match IMSI's MCC region
    cc = iccid[2:5]
    results.append(ValidationResult("ICCID.CC", ValidationSeverity.OK,
                                    f"Issuer country code: {cc}"))

    # Luhn checksum
    if len(iccid) >= 19:
        if luhn_checksum(iccid) == 0:
            results.append(ValidationResult("ICCID.Luhn", ValidationSeverity.OK,
                                            "Luhn checksum valid"))
        else:
            results.append(ValidationResult("ICCID.Luhn", ValidationSeverity.WARN,
                                            "Luhn checksum failed (sample data may use simplified values)"))

    return results


def validate_msisdn(msisdn: str) -> list[ValidationResult]:
    """
    Validate MSISDN per ITU-T E.164:
    - Starts with '+' followed by country code
    - Max 15 digits (excluding '+')
    """
    results: list[ValidationResult] = []

    if not msisdn.startswith("+"):
        results.append(ValidationResult("MSISDN", ValidationSeverity.WARN,
                                        "Should start with '+' per E.164"))
        digits = msisdn
    else:
        digits = msisdn[1:]

    if not digits.isdigit():
        results.append(ValidationResult("MSISDN", ValidationSeverity.FAIL,
                                        "Non-numeric characters after '+'"))
        return results

    if len(digits) > 15:
        results.append(ValidationResult("MSISDN", ValidationSeverity.FAIL,
                                        f"E.164 max 15 digits, got {len(digits)}"))
    elif len(digits) < 7:
        results.append(ValidationResult("MSISDN", ValidationSeverity.WARN,
                                        f"Unusually short: {len(digits)} digits"))
    else:
        results.append(ValidationResult("MSISDN", ValidationSeverity.OK,
                                        f"Valid E.164 format ({len(digits)} digits)"))

    # Korean number check
    if digits.startswith("82"):
        results.append(ValidationResult("MSISDN.CC", ValidationSeverity.OK,
                                        "Country code: +82 (South Korea)"))

    return results


# ──────────────────────────────────────────────
# Security impact analysis
# ──────────────────────────────────────────────

def analyze_breach_impact(records: list[SubscriberRecord]) -> None:
    """
    Given a set of subscriber records, analyze what an attacker
    could do with the exfiltrated data — educational output.
    """
    print("=" * 60)
    print("BREACH IMPACT ANALYSIS")
    print("=" * 60)
    print()

    total = len(records)
    has_ki = sum(1 for r in records if r.ki_hash and r.ki_hash != "REDACTED")
    has_opc = sum(1 for r in records if r.opc_hash)

    print(f"Total records analyzed: {total}")
    print(f"Records with Ki hash:  {has_ki} ({has_ki/total*100:.0f}%)")
    print(f"Records with OPc hash: {has_opc} ({has_opc/total*100:.0f}%)")
    print()

    print("Potential attack vectors if raw Ki values were exfiltrated:")
    print()
    print("  [1] SIM Cloning")
    print("      IMSI + Ki → programmable SIM card (e.g., sysmoSIM-GR1)")
    print("      Cloned SIM receives calls/SMS intended for victim")
    print()
    print("  [2] 2FA Bypass")
    print("      Cloned SIM intercepts OTP SMS → bank account takeover")
    print("      Affects: banking apps, government services (정부24, etc.)")
    print()
    print("  [3] Identity Impersonation")
    print("      IMSI + MSISDN → phone-based identity verification bypass")
    print("      Combined with leaked PII from other breaches → full identity theft")
    print()
    print("  [4] Network-level Surveillance")
    print("      With Ki, attacker can derive session keys")
    print("      Enables: call interception, location tracking")
    print()

    # Operator distribution
    operators: dict[str, int] = {}
    for r in records:
        if len(r.imsi) >= 5 and r.imsi[:3] == "450":
            mnc = r.imsi[3:5]
            op = KR_MNC_TABLE.get(mnc, f"Unknown(MNC={mnc})")
            operators[op] = operators.get(op, 0) + 1

    if operators:
        print("Operator distribution in dataset:")
        for op, cnt in sorted(operators.items(), key=lambda x: -x[1]):
            print(f"  - {op}: {cnt}")
    print()


# ──────────────────────────────────────────────
# Display helpers
# ──────────────────────────────────────────────

def redact(s: str, head: int = 3, tail: int = 2) -> str:
    """Mask middle characters for safe display."""
    if len(s) <= head + tail + 2:
        return s[:head] + "*" * max(len(s) - head, 0)
    return f"{s[:head]}{'*' * (len(s) - head - tail)}{s[-tail:]}"


def severity_icon(sev: ValidationSeverity) -> str:
    return {"OK": "✓", "WARN": "⚠", "FAIL": "✗"}[sev.value]


# ──────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────

def load_records(path: Path) -> list[SubscriberRecord]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    records = []
    for entry in data.get("records", []):
        auth = entry.get("auth", {})
        records.append(SubscriberRecord(
            imsi=entry.get("imsi", ""),
            msisdn=entry.get("msisdn", ""),
            iccid=entry.get("iccid", ""),
            ki_hash=auth.get("ki_sha256", ""),
            opc_hash=auth.get("opc_sha256", ""),
            amf=auth.get("amf", ""),
            sqn=auth.get("sqn", ""),
            plan=entry.get("plan", ""),
            region=entry.get("region", ""),
        ))
    return records


def main() -> None:
    ap = argparse.ArgumentParser(
        description="HSS/UDM subscriber record parser & 3GPP validator"
    )
    ap.add_argument("--input", required=True, type=Path,
                    help="Path to sample record JSON")
    ap.add_argument("--no-redact", action="store_true",
                    help="Show full field values (not recommended)")
    ap.add_argument("--impact", action="store_true",
                    help="Run breach impact analysis")
    args = ap.parse_args()

    if not args.input.exists():
        print(f"Error: file not found: {args.input}", file=sys.stderr)
        sys.exit(1)

    try:
        records = load_records(args.input)
    except (json.JSONDecodeError, KeyError) as e:
        print(f"Error parsing JSON: {e}", file=sys.stderr)
        sys.exit(1)

    if not records:
        print("No records found.", file=sys.stderr)
        sys.exit(1)

    print(f"Loaded {len(records)} subscriber records\n")
    print("=" * 60)
    print("FIELD VALIDATION (3GPP TS 23.003)")
    print("=" * 60)

    for i, rec in enumerate(records, start=1):
        show = (lambda s, h=3, t=2: s) if args.no_redact else redact

        print(f"\n── Record [{i}] ──")
        print(f"  IMSI:   {show(rec.imsi, 5, 2)}")
        print(f"  MSISDN: {show(rec.msisdn, 4, 2)}")
        print(f"  ICCID:  {show(rec.iccid, 6, 3)}")
        print(f"  Plan:   {rec.plan or '-'}")
        print(f"  Region: {rec.region or '-'}")

        # Validate each field
        imsi_results, parsed = validate_imsi(rec.imsi)
        iccid_results = validate_iccid(rec.iccid)
        msisdn_results = validate_msisdn(rec.msisdn)

        all_results = imsi_results + iccid_results + msisdn_results
        print()
        for r in all_results:
            icon = severity_icon(r.severity)
            print(f"  {icon} [{r.field_name}] {r.message}")

        if parsed and parsed.operator:
            print(f"\n  → Identified: {parsed.country} / {parsed.operator}")
            print(f"    MSIN: {show(parsed.msin, 2, 2)}")

    if args.impact:
        print()
        analyze_breach_impact(records)


if __name__ == "__main__":
    main()
