# msldap-esc-analyzer

Parse [msldap](https://github.com/skelsec/msldap) `certify` / `certtemplates` output and flag
Active Directory Certificate Services (ADCS) ESC misconfigurations.

## Covered ESC conditions

| ESC   | Description |
|-------|-------------|
| ESC1  | Enrollee supplies SAN + auth EKU + low-priv enrollment + no approval |
| ESC2  | Any-Purpose EKU or empty EKU + low-priv enrollment |
| ESC3  | Certificate Request Agent EKU + low-priv enrollment (stage 1) |
| ESC4  | Dangerous write ACEs on template object (WriteDACL / WriteOwner / WriteProperty / FullControl) |
| ESC9  | `CT_FLAG_NO_SECURITY_EXTENSION` set — SID binding extension omitted from issued certs |
| ESC13 | `msPKI-RA-Application-Policy` present with issuance policy OID (candidate; requires manual follow-up) |

ESC5, ESC6, ESC7, ESC8, ESC10–ESC12 require CA-level data not present in template output and are
flagged in the report as out-of-scope.

## Usage

```
# From a file
python3 msldap_esc_analyzer.py certtemplates_output.txt

# From stdin (pipe directly from msldap)
msldap ... certtemplates | python3 msldap_esc_analyzer.py -

# JSON output
python3 msldap_esc_analyzer.py certtemplates_output.txt --json

# No color
python3 msldap_esc_analyzer.py certtemplates_output.txt --no-color
```

## Requirements

Python 3.8+, stdlib only — no dependencies.

## Output example

```
========================================================================
  msldap ESC Analyzer
========================================================================
  Templates parsed : 24
  CA services      : 1
  Findings         : 2

  [CRITICAL] ESC1 — VulnerableUserTemplate
  Enrollee can supply arbitrary SAN with auth-capable EKU
    msPKI-Certificate-Name-Flag : 0x00000001 (ENROLLEE_SUPPLIES_SUBJECT set)
    EKU                         : 1.3.6.1.5.5.7.3.2
    Manager approval            : No
    RA signature required       : No
    Low-priv enrollers          : CORP\Domain Users [S-1-5-21-...-513]
    Published CA(s)             : corp-CA

  [HIGH] ESC4 — AnotherTemplate
  Low-priv principal has write control over template object
    Dangerous write ACEs on template object:
      write property: CORP\Domain Users [S-1-5-21-...-513]
    Abuse: modify template flags to enable ESC1, then enroll
```

## Notes

- ESC3 flags the agent template (stage 1 only). A second template allowing
  on-behalf-of enrollment is required to complete the attack chain.
- ESC9 requires the attacker to also have `GenericWrite` on a target account
  and `StrongCertificateBindingEnforcement != 2` on the DC to be exploitable.
- ESC13 is a candidate finding — confirm with an LDAP query for
  `msPKI-Certificate-Policy` on the template and `msDS-OIDToGroupLink` on the
  linked OID object.
