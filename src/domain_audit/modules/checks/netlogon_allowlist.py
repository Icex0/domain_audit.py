"""Netlogon vulnerable-channel allow-list on domain controllers (Onelogon).

Since the Zerologon (CVE-2020-1472) enforcement, DCs refuse Netlogon secure
channels without secure RPC, except for the accounts in the GPO setting
"Domain controller: Allow vulnerable Netlogon secure channel connections"
(registry value VulnerableChannelAllowList, an SDDL security descriptor).
Onelogon (Neff, Holl, Borgolte - USENIX WOOT 2026) shows that accounts on this
allow-list can be taken over through the same AES-CFB8 weakness as Zerologon.
There is no patch; the fix is to remove the exceptions.

The setting lives in [Registry Values] of the Machine GptTmpl.inf, readable by
any domain user; which DCs it reaches is evaluated with utils.gpo_scope. A
value set locally on a DC (not by GPO) needs admin rights to read and isn't
covered.
"""

import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from ldap3.utils.conv import escape_filter_chars

from ...utils.dc import get_domain_controllers
from ...utils.gpo_scope import GPOScope
from ...utils.ldap import LDAPConnection
from ...utils.logger import get_logger
from ...utils.output import write_lines
from ...utils.sysvol import SysvolClient, has_credentials

VALUE_SUFFIX = 'services\\netlogon\\parameters\\vulnerablechannelallowlist'
CHAIN = '1.2.840.113556.1.4.1941'

# SDDL SID aliases that can appear in the allow-list (domain-relative ones get the domain SID)
SDDL_ALIASES = {
    'WD': 'S-1-1-0', 'AU': 'S-1-5-11', 'AN': 'S-1-5-7', 'BA': 'S-1-5-32-544', 'BU': 'S-1-5-32-545',
    'SY': 'S-1-5-18', 'ED': 'S-1-5-9',
}
SDDL_DOMAIN_ALIASES = {'DA': 512, 'DU': 513, 'DG': 514, 'DC': 515, 'DD': 516, 'CA': 517, 'RO': 521}
WELL_KNOWN_NAMES = {'S-1-1-0': 'Everyone', 'S-1-5-11': 'Authenticated Users', 'S-1-5-7': 'Anonymous Logon',
                    'S-1-5-32-544': 'Administrators', 'S-1-5-32-545': 'Users', 'S-1-5-18': 'SYSTEM',
                    'S-1-5-9': 'Enterprise Domain Controllers'}


def parse_allow_list(value: str, domain_sid: str) -> Tuple[Set[str], Set[str]]:
    """(allowed SIDs, denied SIDs) from a GptTmpl value like '1,"O:BAG:BAD:(A;;RC;;;S-1-5-...)"'."""
    raw = (value or '').strip()
    if re.match(r'^\d+,', raw):       # registry type prefix (1 = REG_SZ)
        raw = raw.split(',', 1)[1]
    raw = raw.strip().strip('"')
    dacl = raw.split('D:', 1)[1] if 'D:' in raw else raw
    dacl = dacl.split('S:', 1)[0]   # ignore a SACL
    allowed, denied = set(), set()
    for ace in re.findall(r'\(([^)]*)\)', dacl):
        fields = ace.split(';')
        if len(fields) < 6:
            continue
        ace_type, sid = fields[0].upper(), fields[5].strip()
        if sid.upper() in SDDL_ALIASES:
            sid = SDDL_ALIASES[sid.upper()]
        elif sid.upper() in SDDL_DOMAIN_ALIASES and domain_sid:
            sid = f"{domain_sid}-{SDDL_DOMAIN_ALIASES[sid.upper()]}"
        if ace_type in ('A', 'XA'):
            allowed.add(sid)
        elif ace_type in ('D', 'XD'):
            denied.add(sid)
    return allowed, denied


class NetlogonAllowListChecker:
    """Finds DCs where a GPO allows vulnerable Netlogon secure channels for some accounts."""

    def __init__(self, ldap_conn: LDAPConnection, output_paths: Dict[str, Path], domain: str = None,
                 username: str = None, password: str = None, hashes: str = None):
        self.ldap = ldap_conn
        self.output_paths = output_paths
        self.logger = get_logger()
        self.base_dn = ldap_conn.config.base_dn
        self.domain = domain or ldap_conn.config.domain
        self.username = username
        self.password = password
        self.hashes = hashes

    def describe(self, sid: str) -> str:
        """Name of a SID and, for groups, how many enabled accounts it contains."""
        if sid in WELL_KNOWN_NAMES:
            return f"{WELL_KNOWN_NAMES[sid]} ({sid}) - every matching account"
        try:
            obj = self.ldap.query(self.base_dn, f'(objectSid={sid})',
                                  ['sAMAccountName', 'distinguishedName', 'objectClass'])
        except Exception:
            obj = None
        if not obj:
            return f"{sid} (not resolvable in this domain)"
        obj = obj[0]
        name = obj.get('sAMAccountName') or obj.get('distinguishedName')
        classes = [c.lower() for c in (obj.get('objectClass') or [])]
        if 'group' not in classes:
            return f"{name} ({'computer' if 'computer' in classes else 'user'}, {sid})"
        # Domain Computers/Users membership is mostly through primaryGroupID, which
        # memberOf (and the in-chain matching rule) doesn't include
        rid = sid.rsplit('-', 1)[-1]
        try:
            members = self.ldap.query(
                self.base_dn,
                f'(&(|(objectClass=computer)(objectClass=user))'
                f'(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
                f'(|(memberOf:{CHAIN}:={escape_filter_chars(obj["distinguishedName"])})'
                f'(primaryGroupID={rid})))',
                ['sAMAccountName'])
            count = f"{len(members)} enabled account(s)"
        except Exception:
            count = "members not readable"
        return f"{name} (group, {sid}) - {count}"

    def check_netlogon_allowlist(self):
        self.logger.info("---Checking Netlogon vulnerable channel allow-list (Onelogon)---")
        if not has_credentials(self.username, self.password, self.hashes):
            self.logger.warning("[!] Netlogon allow-list check requires SMB credentials")
            return
        try:
            sysvol = SysvolClient.shared(self.ldap, self.domain, self.username, self.password, self.hashes, self.logger)
            values: Dict[str, str] = {}
            for folder in sysvol.gpo_folders():
                tmpl = sysvol.gpttmpl(folder)
                section = next((v for k, v in tmpl.items() if k.lower() == 'registry values'), {})
                for key, value in section.items():
                    if key.lower().replace('/', '\\').endswith(VALUE_SUFFIX):
                        values[folder.upper()] = value or ''
            if not values:
                self.logger.success("[+] No GPO sets the Netlogon vulnerable channel allow-list "
                                    "(a value set locally on a DC needs admin rights to read)")
                return
            scope = GPOScope(self.ldap, self.logger)
            scope.load()
            domain_sid = scope.domain_sid
            dcs = get_domain_controllers(self.ldap)
        except Exception as e:
            self.logger.error(f"[-] Error checking the Netlogon allow-list: {e}")
            return

        names = {g: (scope.gpos[g].name if g in scope.gpos else g) for g in values}
        effective: Dict[str, List[str]] = {}       # value -> DCs
        verify: List[str] = []
        for dc in dcs:
            dc_name = dc.get('dNSHostName') or dc.get('sAMAccountName')
            res = scope.effective_value(dc, values)
            if res.status == 'configured':
                effective.setdefault(res.value, []).append(f"{dc_name} [GPO: {', '.join(res.gpos)}]")
            elif res.status in ('conflict', 'uncertain'):
                verify.append(f"{dc_name}: {res.status} - {res.reason} ({', '.join(res.gpos)})")

        lines, accounts = [], 0
        for value, dc_list in effective.items():
            allowed, denied = parse_allow_list(value, domain_sid)
            allowed -= denied
            if not allowed:
                continue
            accounts += len(allowed)
            lines += ["Domain controllers applying the allow-list:"] + [f"  {d}" for d in sorted(dc_list)]
            lines += ["Accounts allowed to use vulnerable Netlogon secure channels:"]
            lines += [f"  {self.describe(s)}" for s in sorted(allowed)]
            if denied:
                lines += ["Explicitly denied:"] + [f"  {self.describe(s)}" for s in sorted(denied)]
            lines += [f"Raw value: {value}", ""]

        if lines:
            self.logger.finding(f"Netlogon vulnerable channel allow-list is applied to DCs - {accounts} "
                                "principal(s) can be taken over (Onelogon)")
            write_lines(lines + [
                "The GPO setting 'Domain controller: Allow vulnerable Netlogon secure channel connections'",
                "exempts these accounts from the Zerologon (CVE-2020-1472) enforcement. Onelogon (USENIX",
                "WOOT 2026) shows that accounts on this list can be taken over through the same AES-CFB8",
                "weakness. A group in the list exposes all of its members (for example Domain Computers).",
                "",
                "Recommendation: remove the exceptions from the GPO, fix or replace the devices that",
                "needed them, and monitor Netlogon events 5827, 5828, 5829, 5830 and 5831 on the DCs.",
                "https://softsec.rub.de/publications/woot2026-onelogon/"],
                self.output_paths['findings'] / 'netlogon_vulnerable_channel_allowlist.txt')
        elif effective:
            self.logger.success("[+] The Netlogon allow-list applied to the DCs contains no allowed accounts")
        if verify:
            self.logger.warning(f"[!] Netlogon allow-list GPO scope couldn't be determined for {len(verify)} DC(s) "
                                "- verify manually")
            write_lines(verify, self.output_paths['checks'] / 'netlogon_allowlist_verify.txt')
        if not effective and not verify:
            write_lines([f"GPO '{names[g]}' sets VulnerableChannelAllowList = {v} but applies to no DC"
                         for g, v in values.items()],
                        self.output_paths['data'] / 'netlogon_allowlist_not_applied.txt')
            self.logger.success("[+] GPOs setting the Netlogon allow-list don't apply to any DC")
