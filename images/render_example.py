"""Render images/example_output.svg: a run of domain-audit against an example domain.

Uses the tool's own AuditLogger (rich) with a recording console and rich's
terminal SVG export, so colors and formatting are exactly what the tool prints.
Messages are the checks' real strings; the domain, hosts and counts are examples.

    uv run python images/render_example.py
"""

from pathlib import Path

from rich.console import Console

import domain_audit.utils.logger as logmod

OUT = Path("/opt/audit/corp.local-20261201")

console = Console(record=True, width=100, force_terminal=True, color_system="truecolor")
logmod.console = console  # AuditLogger prints through this module-level console
log = logmod.AuditLogger()


def w(folder: str, name: str):
    log.write(f"Writing to {OUT / folder / name}")


console.print("[bold]$[/bold] domain-audit -d corp.local -dc 10.0.0.5 -u j.doe -p '********'")
log.success("[+] Domain audit started at 2026-12-01 10:14:02")

log.section("Domain information")
log.info("In the domain corp.local there are:")
log.info("- 1842 users")
log.info("- 935 computers")
log.info("- 4 Domain Controllers")
log.info("- 12 of 1611 enabled users (0.7%) are Domain/Enterprise Admins (incl. nested)")

log.section("Security checks - part 1")
log.info("---Checking password policy---")
log.finding("LockOutBadCount is 0, accounts won't be locked!")
w("findings", "passwordpolicy.txt")
log.info("---Checking kerberoastable privileged users---")
log.finding("There are 2 kerberoastable privileged users")
log.finding("SQL Server service account(s) with admin privileges: svc_sql")
w("findings", "administrators_serviceprincipalname.txt")
log.info("---Checking AS-REP roastable users (DONT_REQ_PREAUTH)---")
log.success("[+] No AS-REP roastable users found")

log.section("Security checks - part 4")
log.info("---Checking for vulnerable certificate templates with certipy---")
log.warning("[!] WebServer2: ESC1 - Enrollee supplies subject and template allows client authentication.")
log.info("    [*] Enrollable by: CORP.LOCAL\\Domain Users")
log.finding("Found 1 vulnerable certificate template(s)/CA(s)")
w("findings", "ADCS_vulnerabilities.txt")
log.info("---Checking ADIDNS wildcard record---")
log.finding("No wildcard record in ADIDNS and low-privileged users can add records - "
            "wildcard poisoning possible")
log.info("---Checking DNS zones for nonsecure dynamic updates---")
log.finding("1 DNS zone(s) allow nonsecure dynamic updates: corp.local (domain zone)")
w("findings", "DNS_nonsecure_dynamic_updates.txt")

log.section("Security checks - part 6")
log.info("---Checking LDAP signing and LDAPS channel binding---")
log.success("[+] DC01: LDAP signing IS enforced")
log.finding("DC01: LDAPS channel binding NEVER - relay attacks possible")
log.info("---Checking SYSVOL for passwords---")
log.info("[*] Scanned 214 XML files and 37 script files in SYSVOL of DC01.corp.local")
log.finding("1 Group Policy Preferences passwords (cpassword) found in SYSVOL")
w("findings", "sysvol_gpp_passwords.txt")
log.warning("[!] 3 SYSVOL file(s) contain password keywords or credentials - review the matched "
            "values in sysvol_passwords.txt")

log.section("Security checks - part 7")
log.info("---Checking SMB signing and SMBv1---")
log.info("[*] Checking 312 SMB hosts")
log.finding("41 computers don't require SMB signing")
w("findings", "computers_nosigning.txt")
log.info("---Checking DCs for critical vulnerabilities (Zerologon, NoPac)---")
log.success("[+] No DCs vulnerable to Zerologon")
log.finding("1 DC(s) vulnerable to NoPac (CVE-2021-42278/CVE-2021-42287)")
w("findings", "dc_nopac_vulnerable.txt")

log.success("\n[+] Domain audit completed at 2026-12-01 10:31:47")

svg = console.export_svg(title="domain-audit")
Path(__file__).with_name("example_output.svg").write_text(svg)
print("wrote", Path(__file__).with_name("example_output.svg"))
