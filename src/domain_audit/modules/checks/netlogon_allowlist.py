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

    # Groups that contain every computer account (Users contains Authenticated Users by default)
    ALL_COMPUTERS = {'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545'}
    ALL_DCS = {'S-1-5-9'}

    def _computers(self, extra_filter: str = '') -> List[Dict]:
        """Enabled computer objects (incl. DCs and (g)MSAs, which are computer subclasses)."""
        return self.ldap.query(
            self.base_dn,
            f'(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)){extra_filter})',
            ['sAMAccountName', 'userAccountControl'])

    @staticmethod
    def _split_dcs(computers: List[Dict]) -> Tuple[int, List[str]]:
        dcs = [c.get('sAMAccountName', '?') for c in computers
               if int(c.get('userAccountControl') or 0) & 0x2000]
        return len(computers), sorted(dcs)

    def describe(self, sid: str) -> Tuple[str, int, List[str]]:
        """(description, exposed computer accounts, exposed DC accounts) for an allowed SID.

        Onelogon can only take over accounts that establish Netlogon secure channels:
        computer, DC and managed service accounts (WORKSTATION/SERVER_TRUST_ACCOUNT).
        """
        try:
            if sid in self.ALL_COMPUTERS or sid in self.ALL_DCS:
                comps = self._computers('(userAccountControl:1.2.840.113556.1.4.803:=8192)'
                                        if sid in self.ALL_DCS else '')
                count, dcs = self._split_dcs(comps)
                return (f"{WELL_KNOWN_NAMES.get(sid, sid)} ({sid}) - all {count} computer account(s)"
                        + (f", including domain controllers: {', '.join(dcs)}" if dcs else ''), count, dcs)
            if sid in WELL_KNOWN_NAMES:
                return f"{WELL_KNOWN_NAMES[sid]} ({sid}) - contains no computer accounts", 0, []
            obj = self.ldap.query(self.base_dn, f'(objectSid={sid})',
                                  ['sAMAccountName', 'distinguishedName', 'objectClass', 'userAccountControl'])
        except Exception as e:
            return f"{sid} (could not be resolved: {e})", 0, []
        if not obj:
            return f"{sid} (not resolvable in this domain)", 0, []
        obj = obj[0]
        name = obj.get('sAMAccountName') or obj.get('distinguishedName')
        classes = [c.lower() for c in (obj.get('objectClass') or [])]
        if 'computer' in classes:
            dc = bool(int(obj.get('userAccountControl') or 0) & 0x2000)
            return (f"{name} ({'domain controller' if dc else 'computer account'}, {sid})", 1, [name] if dc else [])
        if 'group' not in classes:
            return (f"{name} (user, {sid}) - not exposed: only computer, DC and managed service "
                    "accounts can be taken over", 0, [])
        # Domain Computers / Domain Controllers membership is mostly through primaryGroupID,
        # which memberOf (and the in-chain matching rule) doesn't include
        rid = sid.rsplit('-', 1)[-1]
        try:
            comps = self._computers(f'(|(memberOf:{CHAIN}:={escape_filter_chars(obj["distinguishedName"])})'
                                    f'(primaryGroupID={rid}))')
        except Exception:
            return f"{name} (group, {sid}) - members not readable", 0, []
        count, dcs = self._split_dcs(comps)
        return (f"{name} (group, {sid}) - {count} computer account(s)"
                + (f", including domain controllers: {', '.join(dcs)}" if dcs else ''), count, dcs)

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

        lines, exposed, exposed_dcs = [], 0, set()
        for value, dc_list in effective.items():
            allowed, denied = parse_allow_list(value, domain_sid)
            allowed -= denied
            if not allowed:
                continue
            described = [self.describe(s) for s in sorted(allowed)]
            exposed += sum(d[1] for d in described)
            exposed_dcs.update(dc for d in described for dc in d[2])
            lines += ["Domain controllers applying the allow-list:"] + [f"  {d}" for d in sorted(dc_list)]
            lines += ["Accounts allowed to use vulnerable Netlogon secure channels:"]
            lines += [f"  {d[0]}" for d in described]
            if denied:
                lines += ["Explicitly denied:"] + [f"  {self.describe(s)[0]}" for s in sorted(denied)]
            lines += [f"Raw value: {value}", ""]

        if lines:
            if exposed_dcs:
                self.logger.finding(f"Netlogon vulnerable channel allow-list exposes domain controller account(s) "
                                    f"{', '.join(sorted(exposed_dcs))} - domain compromise via Onelogon")
            else:
                self.logger.finding(f"Netlogon vulnerable channel allow-list applied to DCs - {exposed} computer "
                                    "account(s) can be taken over (Onelogon)")
            impact = ([
                "A domain controller account is exposed: taking it over gives control of the domain",
                "(for example through DCSync).", ""] if exposed_dcs else [])
            write_lines(lines + impact + [
                "The GPO setting 'Domain controller: Allow vulnerable Netlogon secure channel connections'",
                "exempts these accounts from the Zerologon (CVE-2020-1472) enforcement. Onelogon (USENIX",
                "WOOT 2026) shows that an unprivileged attacker on the network can take over an exempted",
                "computer, DC or managed service account in about 30-40 minutes by clearing its password",
                "(no account is needed for one of the two variants). A group in the list exposes all of",
                "its computer members; Everyone or Authenticated Users expose every computer account,",
                "including the domain controllers. Microsoft has not released a patch.",
                "",
                "Do not exploit this during a test: the attack clears the target account's password,",
                "which breaks that computer (or the domain, for a DC) until it is reset.",
                "",
                "Recommendation: remove the exceptions from the GPO (and the VulnerableChannelAllowList",
                "value on every DC), move devices that can't use secure RPC to a separate forest, and",
                "restrict who can edit this GPO and registry value. Monitor Netlogon events 5805, 5827,",
                "5828, 5830 and 5831 on the DCs.",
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
