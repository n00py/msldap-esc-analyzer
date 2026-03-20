#!/usr/bin/env python3
"""
msldap_esc_analyzer.py
Parse msldap `certify` / `certtemplates` output and flag ESC conditions.

Usage:
    python3 msldap_esc_analyzer.py <input_file>
    msldap ... | python3 msldap_esc_analyzer.py -

Covered:
    ESC1  — Enrollee supplies SAN + Client Auth EKU + low-priv enrollment + no approval
    ESC2  — Any-Purpose EKU or empty EKU + low-priv enrollment
    ESC3  — Certificate Request Agent EKU + low-priv enrollment (stage 1 of ESC3 chain)
    ESC4  — Dangerous write ACEs on the template object (WriteDACL / WriteOwner / WriteProperty / FullControl)
            held by low-privilege principals
    ESC9  — CT_FLAG_NO_SECURITY_EXTENSION set on template (msPKI-Certificate-Name-Flag & 0x80000)
    ESC13 — msPKI-Certificate-Policy present with issuance policy OIDs (requires further OID→group lookup)

Not covered (require CA-level data not present in template output):
    ESC5  — CA object ACL (requires separate CA ACL query)
    ESC6  — EDITF_ATTRIBUTESUBJECTALTNAME2 on CA (certutil -getreg or CA object attribute)
    ESC7  — ManageCA / ManageCertificates on CA ACL
    ESC8  — HTTP/HTTPS enrollment endpoint (requires web check or CA config)
    ESC10 — Weak certificate mappings (DC registry / AD configuration)
    ESC11 — IF_ENFORCEENCRYPTICERTREQUEST not set on CA
    ESC12 — SCEP / NDES misconfiguration
"""

import json
import re
import sys
import argparse
from dataclasses import dataclass, field
from typing import Optional

# ---------------------------------------------------------------------------
# msPKI-Certificate-Name-Flag bits
# ---------------------------------------------------------------------------
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT           = 0x00000001
CT_FLAG_ADD_EMAIL                           = 0x00000002
CT_FLAG_ADD_OBJ_GUID                        = 0x00000004
CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT   = 0x00000008
CT_FLAG_ADD_DIRECTORY_PATH                  = 0x00000100
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME  = 0x00010000
CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS      = 0x00400000
CT_FLAG_SUBJECT_ALT_REQUIRE_SPN             = 0x00800000
CT_FLAG_SUBJECT_ALT_REQUIRE_DIRECTORY_GUID  = 0x01000000
CT_FLAG_SUBJECT_ALT_REQUIRE_UPN             = 0x02000000
CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL           = 0x04000000
CT_FLAG_SUBJECT_ALT_REQUIRE_DNS             = 0x08000000
CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN           = 0x10000000
CT_FLAG_SUBJECT_REQUIRE_EMAIL               = 0x20000000
CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME         = 0x40000000
CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH      = 0x80000000
CT_FLAG_NO_SECURITY_EXTENSION               = 0x00080000  # ESC9

# ---------------------------------------------------------------------------
# msPKI-Enrollment-Flag bits
# ---------------------------------------------------------------------------
CT_FLAG_INCLUDE_SYMMETRIC_ALGORITHMS                = 0x00000001
CT_FLAG_PEND_ALL_REQUESTS                           = 0x00000002  # manager approval
CT_FLAG_PUBLISH_TO_KRA_CONTAINER                    = 0x00000004
CT_FLAG_PUBLISH_TO_DS                               = 0x00000008
CT_FLAG_AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE   = 0x00000010
CT_FLAG_AUTO_ENROLLMENT                             = 0x00000020
CT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT     = 0x00000040
CT_FLAG_USER_INTERACTION_REQUIRED                   = 0x00000100
CT_FLAG_REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE = 0x00000400
CT_FLAG_ALLOW_ENROLL_ON_BEHALF_OF                   = 0x00000800

# ---------------------------------------------------------------------------
# OIDs
# ---------------------------------------------------------------------------
CLIENT_AUTH_OID      = "1.3.6.1.5.5.7.3.2"
SERVER_AUTH_OID      = "1.3.6.1.5.5.7.3.1"
ANY_PURPOSE_OID      = "2.5.29.37.0"
CERT_REQ_AGENT_OID   = "1.3.6.1.4.1.311.20.2.1"
PKINIT_KDC_OID       = "1.3.6.1.5.2.3.5"
SMARTCARD_OID        = "1.3.6.1.4.1.311.20.2.2"

EKU_NAME_TO_OID = {
    "client authentication":        CLIENT_AUTH_OID,
    "server authentication":        SERVER_AUTH_OID,
    "any purpose":                  ANY_PURPOSE_OID,
    "certificate request agent":    CERT_REQ_AGENT_OID,
    "kdc authentication":           PKINIT_KDC_OID,
    "smart card logon":             SMARTCARD_OID,
    "smartcard logon":              SMARTCARD_OID,
}

AUTH_EKUS = {CLIENT_AUTH_OID, PKINIT_KDC_OID, SMARTCARD_OID, ANY_PURPOSE_OID}

# ---------------------------------------------------------------------------
# Well-known low-privilege SIDs / group name fragments
# ---------------------------------------------------------------------------
LOW_PRIV_SIDS = {
    "S-1-1-0",    # Everyone
    "S-1-5-11",   # Authenticated Users
    "S-1-5-17",   # IUSR
}

LOW_PRIV_NAME_FRAGMENTS = [
    "domain users",
    "domain computers",
    "authenticated users",
    "everyone",
    "users",
    "ras and ias servers",
]

HIGH_PRIV_SIDS = {
    "S-1-5-18",   # SYSTEM / Local System
    "S-1-5-9",    # Enterprise Domain Controllers
}

HIGH_PRIV_NAME_FRAGMENTS = [
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "domain controllers",
    "enterprise read-only domain controllers",
    "local system",
    "enterprise domain controllers",
]

# Write ACE right strings that indicate dangerous template-object control
DANGEROUS_WRITE_RIGHTS = {
    "write dacl",
    "write owner",
    "write property",
    "full control",
}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Principal:
    name: str
    sid: str

    def is_low_priv(self) -> bool:
        if self.sid in LOW_PRIV_SIDS:
            return True
        if self.sid in HIGH_PRIV_SIDS:
            return False
        name_lower = self.name.lower()
        if any(frag in name_lower for frag in HIGH_PRIV_NAME_FRAGMENTS):
            return False
        if any(frag in name_lower for frag in LOW_PRIV_NAME_FRAGMENTS):
            return True
        return False


@dataclass
class CertTemplate:
    name: str = ""
    dn: str = ""
    schema_version: int = 1
    enroll_services: list = field(default_factory=list)
    name_flag: int = 0
    enrollment_flag: int = 0
    ra_signature: int = 0
    ekus: list = field(default_factory=list)
    app_policy: list = field(default_factory=list)
    ra_app_policy: str = ""
    enrollment_rights: list = field(default_factory=list)   # list[Principal]
    autoenrollment_rights: list = field(default_factory=list)
    all_extended_rights: list = field(default_factory=list)
    write_acl_principals: dict = field(default_factory=dict)  # right -> list[Principal]


@dataclass
class EnrollmentService:
    name: str = ""
    dns_name: str = ""
    templates: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def parse_principal(line: str) -> Optional[Principal]:
    """Parse a line like '  sevenkingdoms\\Domain Users [S-1-5-21-...-513]'"""
    m = re.match(r'\s+(.+?)\s+\[([^\]]+)\]\s*$', line)
    if m:
        return Principal(name=m.group(1).strip(), sid=m.group(2).strip())
    return None


def eku_string_to_oids(eku_str: str) -> list:
    """Convert human-readable EKU string to list of OIDs where known."""
    if not eku_str.strip():
        return []
    oids = []
    for part in eku_str.split(","):
        part = part.strip().lower()
        oid = EKU_NAME_TO_OID.get(part)
        if oid:
            oids.append(oid)
        else:
            # Keep the raw string for display; might be an OID directly
            oids.append(part)
    return oids


def parse_output(text: str) -> tuple:
    """
    Returns (list[CertTemplate], list[EnrollmentService])
    """
    templates = []
    services = []

    current_template: Optional[CertTemplate] = None
    current_service: Optional[EnrollmentService] = None
    current_section = None   # "enrollment_rights", "autoenroll_rights", "all_extended", "write_right"
    current_write_right = None

    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # --- Block headers ---
        if stripped == "== MSADEnrollmentService ==":
            if current_template:
                templates.append(current_template)
                current_template = None
            if current_service:
                services.append(current_service)
            current_service = EnrollmentService()
            current_section = None
            i += 1
            continue

        if stripped == "== MSADCertificateTemplate ==":
            if current_template:
                templates.append(current_template)
            if current_service:
                services.append(current_service)
                current_service = None
            current_template = CertTemplate()
            current_section = None
            i += 1
            continue

        # --- Enrollment service fields ---
        if current_service is not None and current_template is None:
            if stripped.startswith("Name:"):
                current_service.name = stripped[5:].strip()
            elif stripped.startswith("DNS name:"):
                current_service.dns_name = stripped[9:].strip()
            elif stripped.startswith("Templates:"):
                current_service.templates = [t.strip() for t in stripped[10:].split(",")]
            i += 1
            continue

        # --- Template fields ---
        if current_template is not None:
            if stripped.startswith("Name:"):
                current_template.name = stripped[5:].strip()
            elif stripped.startswith("distinguishedName:"):
                current_template.dn = stripped[18:].strip()
            elif stripped.startswith("Schema Version:"):
                try:
                    current_template.schema_version = int(stripped.split(":")[1].strip())
                except ValueError:
                    pass
            elif stripped.startswith("Enroll Services:"):
                current_template.enroll_services.append(stripped[16:].strip())
            elif stripped.startswith("msPKI-Certificate-Name-Flag:"):
                try:
                    val = int(stripped.split(":", 1)[1].strip())
                    current_template.name_flag = val & 0xFFFFFFFF
                except ValueError:
                    pass
            elif stripped.startswith("msPKI-Enrollment-Flag:"):
                try:
                    current_template.enrollment_flag = int(stripped.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif stripped.startswith("msPKI-RA-Signature:"):
                try:
                    current_template.ra_signature = int(stripped.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif stripped.startswith("pKIExtendedKeyUsage:"):
                eku_str = stripped[20:].strip()
                current_template.ekus = eku_string_to_oids(eku_str)
            elif stripped.startswith("msPKI-Certificate-Application-Policy:"):
                policy_str = stripped[37:].strip()
                current_template.app_policy = eku_string_to_oids(policy_str)
            elif stripped.startswith("msPKI-RA-Application-Policy:"):
                current_template.ra_app_policy = stripped[28:].strip()

            # --- Permission sections ---
            elif stripped == "Enrollment Rights":
                current_section = "enrollment_rights"
            elif stripped == "AutoEnrollment Rights":
                current_section = "autoenroll_rights"
            elif stripped == "All Extended Rights":
                current_section = "all_extended_rights"
            elif stripped.lower() in DANGEROUS_WRITE_RIGHTS:
                current_section = "write_right"
                current_write_right = stripped.lower()
                if current_write_right not in current_template.write_acl_principals:
                    current_template.write_acl_principals[current_write_right] = []
            elif stripped in {"Object Control Permissions", "Permissions",
                               "Enrollment Permissions", "SDDL", "Owner"}:
                current_section = stripped.lower().replace(" ", "_")

            # --- Principal lines (indented, contain [SID]) ---
            elif re.match(r'\s{4,}.+\[S-1-', line):
                p = parse_principal(line)
                if p:
                    if current_section == "enrollment_rights":
                        current_template.enrollment_rights.append(p)
                    elif current_section == "autoenroll_rights":
                        current_template.autoenrollment_rights.append(p)
                    elif current_section == "all_extended_rights":
                        current_template.all_extended_rights.append(p)
                    elif current_section == "write_right" and current_write_right:
                        current_template.write_acl_principals[current_write_right].append(p)

        i += 1

    if current_template:
        templates.append(current_template)
    if current_service:
        services.append(current_service)

    return templates, services


# ---------------------------------------------------------------------------
# ESC checks
# ---------------------------------------------------------------------------

def effective_ekus(t: CertTemplate) -> list:
    """Schema v2+ prefers msPKI-Certificate-Application-Policy over pKIExtendedKeyUsage."""
    if t.schema_version >= 2 and t.app_policy:
        return t.app_policy
    return t.ekus


def is_auth_eku(t: CertTemplate) -> bool:
    ekus = effective_ekus(t)
    if not ekus:
        return True  # empty = any purpose
    return any(e in AUTH_EKUS for e in ekus)


def is_any_purpose_eku(t: CertTemplate) -> bool:
    ekus = effective_ekus(t)
    return not ekus or ANY_PURPOSE_OID in ekus


def is_cert_request_agent_eku(t: CertTemplate) -> bool:
    ekus = effective_ekus(t)
    return CERT_REQ_AGENT_OID in ekus


def low_priv_enrollers(t: CertTemplate) -> list:
    """All enrollment principals (enrollment rights + all extended rights) that are low-priv."""
    all_enrollers = t.enrollment_rights + t.all_extended_rights
    return [p for p in all_enrollers if p.is_low_priv()]


def is_published(t: CertTemplate) -> bool:
    return bool(t.enroll_services)


def manager_approval(t: CertTemplate) -> bool:
    return bool(t.enrollment_flag & CT_FLAG_PEND_ALL_REQUESTS)


def ra_signature_required(t: CertTemplate) -> bool:
    return t.ra_signature > 0


@dataclass
class Finding:
    esc: str
    template: str
    severity: str
    summary: str
    detail: list = field(default_factory=list)


def check_esc1(t: CertTemplate) -> Optional[Finding]:
    """
    ESC1: enrollee supplies SAN + Client/PKINIT Auth EKU + low-priv enrollment
          + no manager approval + no RA signature required + published
    """
    if not (t.name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT):
        return None
    if not is_auth_eku(t):
        return None
    if manager_approval(t):
        return None
    if ra_signature_required(t):
        return None
    lp = low_priv_enrollers(t)
    if not lp:
        return None
    if not is_published(t):
        return None

    enrollers = ", ".join(f"{p.name} [{p.sid}]" for p in lp)
    ekus_display = effective_ekus(t) or ["(any)"]
    return Finding(
        esc="ESC1",
        template=t.name,
        severity="CRITICAL",
        summary="Enrollee can supply arbitrary SAN with auth-capable EKU",
        detail=[
            f"  msPKI-Certificate-Name-Flag : 0x{t.name_flag:08X} (ENROLLEE_SUPPLIES_SUBJECT set)",
            f"  EKU                         : {', '.join(ekus_display)}",
            f"  Manager approval            : No",
            f"  RA signature required       : No",
            f"  Low-priv enrollers          : {enrollers}",
            f"  Published CA(s)             : {', '.join(t.enroll_services)}",
        ],
    )


def check_esc2(t: CertTemplate) -> Optional[Finding]:
    """
    ESC2: Any-Purpose EKU or empty EKU + low-priv enrollment + no approval
    (Distinct from ESC1 — no SAN supply flag required; any cert is any-purpose)
    """
    if not is_any_purpose_eku(t):
        return None
    if manager_approval(t):
        return None
    if not is_published(t):
        return None
    lp = low_priv_enrollers(t)
    if not lp:
        return None
    # Skip if already caught by ESC1 to avoid duplicate findings
    if t.name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT:
        return None

    enrollers = ", ".join(f"{p.name} [{p.sid}]" for p in lp)
    ekus = effective_ekus(t)
    eku_display = ', '.join(ekus) if ekus else "(empty — any purpose)"
    return Finding(
        esc="ESC2",
        template=t.name,
        severity="HIGH",
        summary="Any-purpose or empty EKU with low-priv enrollment",
        detail=[
            f"  EKU                : {eku_display}",
            f"  Manager approval   : No",
            f"  Low-priv enrollers : {enrollers}",
        ],
    )


def check_esc3(t: CertTemplate) -> Optional[Finding]:
    """
    ESC3 (stage 1): Certificate Request Agent EKU + low-priv enrollment + no approval
    A second template that allows on-behalf-of enrollment is needed to complete the chain,
    but this flags the agent template half.
    """
    if not is_cert_request_agent_eku(t):
        return None
    if manager_approval(t):
        return None
    lp = low_priv_enrollers(t)
    if not lp:
        return None

    enrollers = ", ".join(f"{p.name} [{p.sid}]" for p in lp)
    return Finding(
        esc="ESC3",
        template=t.name,
        severity="HIGH",
        summary="Certificate Request Agent template enrollable by low-priv principal (ESC3 stage 1)",
        detail=[
            f"  EKU                : Certificate Request Agent",
            f"  Manager approval   : No",
            f"  Low-priv enrollers : {enrollers}",
            f"  NOTE: Requires a second template allowing on-behalf-of enrollment to complete attack",
        ],
    )


def check_esc4(t: CertTemplate) -> Optional[Finding]:
    """
    ESC4: Low-priv principal holds WriteDACL / WriteOwner / WriteProperty / FullControl
    on the template object itself — allows modifying template to introduce ESC1.
    attacker_principals: optional set of SIDs/name-fragments to focus on;
                         defaults to all low-priv heuristic.
    """
    hits = []
    for right, principals in t.write_acl_principals.items():
        for p in principals:
            if p.is_low_priv():
                hits.append((right, p))

    if not hits:
        return None

    detail_lines = [f"  Dangerous write ACEs on template object:"]
    for right, p in hits:
        detail_lines.append(f"    {right}: {p.name} [{p.sid}]")
    detail_lines.append(f"  Abuse: modify template flags to enable ESC1, then enroll")

    return Finding(
        esc="ESC4",
        template=t.name,
        severity="HIGH",
        summary="Low-priv principal has write control over template object",
        detail=detail_lines,
    )


def check_esc9(t: CertTemplate) -> Optional[Finding]:
    """
    ESC9: CT_FLAG_NO_SECURITY_EXTENSION (0x80000) set on msPKI-Certificate-Name-Flag.
    The szOID_NTDS_CA_SECURITY_EXT is not embedded in issued certs, breaking
    the SID binding introduced in KB5014754. Exploitable if combined with
    GenericWrite on a user + StrongCertificateBindingEnforcement != 2.
    """
    if not (t.name_flag & CT_FLAG_NO_SECURITY_EXTENSION):
        return None
    if not is_published(t):
        return None
    lp = low_priv_enrollers(t)
    if not lp:
        return None

    enrollers = ", ".join(f"{p.name} [{p.sid}]" for p in lp)
    return Finding(
        esc="ESC9",
        template=t.name,
        severity="MEDIUM",
        summary="CT_FLAG_NO_SECURITY_EXTENSION set — SID binding extension omitted from issued certs",
        detail=[
            f"  msPKI-Certificate-Name-Flag : 0x{t.name_flag:08X} (NO_SECURITY_EXTENSION set)",
            f"  Low-priv enrollers          : {enrollers}",
            f"  NOTE: Exploitable if attacker has GenericWrite on a target account AND",
            f"        StrongCertificateBindingEnforcement != 2 on the DC",
        ],
    )


def check_esc13(t: CertTemplate) -> Optional[Finding]:
    """
    ESC13: Template linked to an issuance policy OID that is associated with a
    universal group via OID→group link (msDS-OIDToGroupLink). Enrolling in this
    template grants the SID of that group in the PAC.
    msldap output doesn't include msPKI-Certificate-Policy directly, but the
    presence of msPKI-RA-Application-Policy with a non-standard value is a hint.
    Flag for manual follow-up rather than a confirmed finding.
    """
    # ra_app_policy containing a non-standard OID string is the closest signal
    # from this output format. Real detection needs msPKI-Certificate-Policy attr.
    if not t.ra_app_policy:
        return None
    # Filter out known-benign RA policies
    benign = {"qualified subordination"}
    if t.ra_app_policy.lower().strip() in benign:
        return None
    # If it looks like a raw OID blob (SCEP/NDES style), skip
    if "`" in t.ra_app_policy:
        return None

    lp = low_priv_enrollers(t)
    if not lp:
        return None

    return Finding(
        esc="ESC13",
        template=t.name,
        severity="INFO",
        summary="Template has msPKI-RA-Application-Policy — possible issuance policy OID (ESC13 candidate)",
        detail=[
            f"  msPKI-RA-Application-Policy : {t.ra_app_policy}",
            f"  NOTE: Confirm with: ldap query msPKI-Certificate-Policy on this template",
            f"        then check msDS-OIDToGroupLink on that OID object",
        ],
    )


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLOR = {
    "CRITICAL": "\033[91m",  # bright red
    "HIGH":     "\033[93m",  # yellow
    "MEDIUM":   "\033[94m",  # blue
    "LOW":      "\033[96m",  # cyan
    "INFO":     "\033[37m",  # white
    "RESET":    "\033[0m",
}


def colorize(text: str, severity: str, use_color: bool) -> str:
    if not use_color:
        return text
    c = SEVERITY_COLOR.get(severity, "")
    r = SEVERITY_COLOR["RESET"]
    return f"{c}{text}{r}"


def analyze(templates: list, services: list, use_color: bool = True) -> list:
    findings = []
    checks = [check_esc1, check_esc2, check_esc3, check_esc4, check_esc9, check_esc13]

    for t in templates:
        for check in checks:
            f = check(t)
            if f:
                findings.append(f)

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    return findings


def print_report(findings: list, templates: list, services: list, use_color: bool = True):
    print()
    print("=" * 72)
    print("  msldap ESC Analyzer")
    print("=" * 72)
    print(f"  Templates parsed : {len(templates)}")
    print(f"  CA services      : {len(services)}")
    print(f"  Findings         : {len(findings)}")

    if services:
        print()
        print("  Enrollment Services:")
        for s in services:
            print(f"    {s.name} ({s.dns_name})")
            for tpl in s.templates:
                print(f"      template: {tpl}")

    print()

    if not findings:
        print("  No ESC conditions identified in template data.")
        print()
        print("  NOTE: ESC5, ESC6, ESC7, ESC8, ESC10-ESC12 require CA-level data.")
        print("        Run: certipy find -vulnerable  OR  query the CA object ACL separately.")
        print()
        return

    for f in findings:
        sev_label = colorize(f"[{f.severity}]", f.severity, use_color)
        esc_label = colorize(f.esc, f.severity, use_color)
        print(f"  {sev_label} {esc_label} — {f.template}")
        print(f"  {f.summary}")
        for line in f.detail:
            print(f"  {line}")
        print()

    print("-" * 72)
    print("  ESC conditions NOT checked (require CA-level data):")
    print("    ESC5  — CA object ACL (WriteDACL/WriteOwner on CA object)")
    print("    ESC6  — EDITF_ATTRIBUTESUBJECTALTNAME2 flag on CA")
    print("    ESC7  — ManageCA / ManageCertificates on CA ACL")
    print("    ESC8  — HTTP/HTTPS ADCS enrollment endpoint accessible")
    print("    ESC10 — Weak certificate-to-account mapping (DC registry)")
    print("    ESC11 — IF_ENFORCEENCRYPTICERTREQUEST not set on CA")
    print("    ESC12 — SCEP / NDES misconfiguration")
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description="Parse msldap certify/certtemplates output and flag ESC conditions"
    )
    ap.add_argument(
        "input",
        nargs="?",
        default="-",
        help="Input file path, or '-' for stdin (default: stdin)",
    )
    ap.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Output findings as JSON",
    )
    args = ap.parse_args()

    if args.input == "-":
        text = sys.stdin.read()
    else:
        with open(args.input, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()

    templates, services = parse_output(text)
    findings = analyze(templates, services)

    if args.json:
        out = []
        for f in findings:
            out.append({
                "esc": f.esc,
                "template": f.template,
                "severity": f.severity,
                "summary": f.summary,
                "detail": f.detail,
            })
        print(json.dumps(out, indent=2))
    else:
        use_color = not args.no_color and sys.stdout.isatty()
        print_report(findings, templates, services, use_color=use_color)


if __name__ == "__main__":
    main()