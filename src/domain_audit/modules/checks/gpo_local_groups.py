"""Broad groups added to privileged local groups by GPO.

Two GPO mechanisms change local group membership on computers:
- Restricted Groups (Machine GptTmpl.inf, [Group Membership]):
    *S-1-5-32-544__Members = *S-1-5-21-...-513   -> REPLACES the membership
    *S-1-5-21-...-513__Memberof = *S-1-5-32-544  -> ADDS the group
  When several GPOs set __Members for the same group, the one with the
  highest precedence wins, so that case is evaluated with GPOScope.
- Group Policy Preferences (Machine/Preferences/Groups/Groups.xml): Member
  elements with action ADD add members; item-level targeting can limit the
  computers an item applies to and is reported for verification.

A broad group (Everyone, Authenticated Users, Domain Users, ...) in
Administrators, Backup Operators or Hyper-V Administrators gives every
member admin rights on the computers the GPO applies to. On a domain
controller the local Administrators group is the domain's built-in
Administrators group, so there it means domain compromise.
"""

import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from ...utils.gpo_scope import GPOScope
from ...utils.ldap import LDAPConnection
from ...utils.logger import get_logger
from ...utils.output import write_lines
from ...utils.sysvol import SysvolClient, has_credentials

GROUPS_XML = 'Machine/Preferences/Groups/Groups.xml'

# Local groups that matter: 'admin' = admin-equivalent (finding), 'logon' = remote logon (review)
LOCAL_GROUPS = {
    'S-1-5-32-544': ('Administrators', 'admin'),
    'S-1-5-32-551': ('Backup Operators', 'admin'),
    'S-1-5-32-578': ('Hyper-V Administrators', 'admin'),
    'S-1-5-32-555': ('Remote Desktop Users', 'logon'),
    'S-1-5-32-580': ('Remote Management Users', 'logon'),
}
_LOCAL_GROUP_NAMES = {name.lower(): sid for sid, (name, _) in LOCAL_GROUPS.items()}

BROAD_WELL_KNOWN = {
    'S-1-1-0': 'Everyone',
    'S-1-5-11': 'Authenticated Users',
    'S-1-5-7': 'Anonymous Logon',
    'S-1-5-4': 'Interactive',
    'S-1-5-32-545': 'Users',
}
BROAD_DOMAIN_RIDS = {513: 'Domain Users', 514: 'Domain Guests', 515: 'Domain Computers'}
_BROAD_NAMES = {n.lower() for n in list(BROAD_WELL_KNOWN.values()) + list(BROAD_DOMAIN_RIDS.values())}
_SID_RE = re.compile(r'^S-1-[0-9-]+$', re.IGNORECASE)


@dataclass(frozen=True)
class Grant:
    guid: str           # GPO GUID, upper with braces
    local_sid: str      # target local group SID
    principal: str      # display name of the broad principal
    source: str         # 'Restricted Groups (Members)', 'Restricted Groups (MemberOf)', 'GPP Groups.xml'
    replace: bool       # Restricted Groups __Members semantics
    targeted: bool = False  # GPP item-level targeting present


def _strip_name(value: str) -> str:
    value = value.strip().strip('"').lstrip('*').strip()
    return value.split('\\')[-1].strip()


class GPOLocalGroupsChecker:
    """Finds GPOs that put broad groups into privileged local groups."""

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
        self.domain_sid = None

    # ---- principal helpers ----
    def broad_name(self, member: str) -> Optional[str]:
        """Display name if member (SID or name, with or without '*'/domain prefix) is a broad group."""
        raw = member.strip().strip('"').lstrip('*').strip()
        if _SID_RE.match(raw):
            sid = raw.upper()
            if sid in BROAD_WELL_KNOWN:
                return BROAD_WELL_KNOWN[sid]
            if self.domain_sid and sid.startswith(self.domain_sid.upper() + '-'):
                rid = sid.rsplit('-', 1)[1]
                if rid.isdigit() and int(rid) in BROAD_DOMAIN_RIDS:
                    return BROAD_DOMAIN_RIDS[int(rid)]
            return None
        name = _strip_name(raw)
        return name if name.lower() in _BROAD_NAMES else None

    @staticmethod
    def local_group_sid(value: str) -> Optional[str]:
        raw = value.strip().strip('"').lstrip('*').strip()
        if _SID_RE.match(raw):
            return raw.upper() if raw.upper() in LOCAL_GROUPS else None
        name = _strip_name(raw).lower()
        name = re.sub(r'\s*\(built-in\)$', '', name)
        return _LOCAL_GROUP_NAMES.get(name)

    # ---- parsers ----
    def grants_from_gpttmpl(self, guid: str, tmpl: Dict[str, Dict[str, str]]) -> Tuple[List[Grant], Dict[str, bool]]:
        """Grants from [Group Membership], plus {local_sid: broad?} for __Members (replace) entries."""
        grants, members_set = [], {}
        section = next((v for k, v in tmpl.items() if k.lower() == 'group membership'), {})
        for key, value in section.items():
            key = key.strip()
            values = [v for v in (value or '').split(',') if v.strip()]
            if key.lower().endswith('__members'):
                local = self.local_group_sid(key[:-len('__members')])
                if not local:
                    continue
                broad = [b for b in (self.broad_name(v) for v in values) if b]
                members_set[local] = bool(broad)
                grants += [Grant(guid, local, b, 'Restricted Groups (Members)', True) for b in broad]
            elif key.lower().endswith('__memberof'):
                broad = self.broad_name(key[:-len('__memberof')])
                if not broad:
                    continue
                for target in values:
                    local = self.local_group_sid(target)
                    if local:
                        grants.append(Grant(guid, local, broad, 'Restricted Groups (MemberOf)', False))
        return grants, members_set

    def grants_from_groups_xml(self, guid: str, content: bytes) -> List[Grant]:
        text = content.decode('utf-16') if content.startswith((b'\xff\xfe', b'\xfe\xff')) \
            else content.decode('utf-8-sig', errors='ignore')
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return []
        local = lambda el: el.tag.split('}')[-1]
        grants = []
        for group in root.iter():
            if local(group) != 'Group':
                continue
            props = next((c for c in group if local(c) == 'Properties'), None)
            if props is None or props.get('action', 'U').upper() == 'D':
                continue
            target = self.local_group_sid(props.get('groupSid') or '') or \
                self.local_group_sid(props.get('groupName') or group.get('name') or '')
            if not target:
                continue
            targeted = any(local(c) == 'Filters' and len(c) for c in group)
            for member in props.iter():
                if local(member) != 'Member' or member.get('action', 'ADD').upper() != 'ADD':
                    continue
                broad = self.broad_name(member.get('sid') or '') or self.broad_name(member.get('name') or '')
                if broad:
                    grants.append(Grant(guid, target, broad, 'GPP Groups.xml', False, targeted))
        return grants

    # ---- check ----
    def check_gpo_local_groups(self):
        self.logger.info("---Checking GPOs adding broad groups to privileged local groups---")
        if not has_credentials(self.username, self.password, self.hashes):
            self.logger.warning("[!] GPO local group check requires SMB credentials")
            return
        try:
            sysvol = SysvolClient.shared(self.ldap, self.domain, self.username, self.password, self.hashes, self.logger)
            scope = GPOScope(self.ldap, self.logger)
            scope.load()
            self.domain_sid = scope.domain_sid
            linked = scope.linked_gpo_guids()

            grants: List[Grant] = []
            members_by_group: Dict[str, Dict[str, bool]] = defaultdict(dict)  # local sid -> {guid: broad?}
            for folder in sysvol.gpo_folders():
                guid = folder.upper()
                g, members_set = self.grants_from_gpttmpl(guid, sysvol.gpttmpl(folder))
                grants += g
                for local_sid, broad in members_set.items():
                    members_by_group[local_sid][guid] = broad
                xml = sysvol.gpo_file(folder, GROUPS_XML)
                if xml:
                    grants += self.grants_from_groups_xml(guid, xml)

            if not grants:
                self.logger.success("[+] No GPO adds Everyone, Authenticated Users, Domain Users or similar "
                                    "groups to privileged local groups")
                return

            computers = self.ldap.query(
                search_base=self.base_dn,
                search_filter='(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))',
                attributes=['sAMAccountName', 'distinguishedName', 'objectSid', 'primaryGroupID',
                            'userAccountControl'])
        except Exception as e:
            self.logger.error(f"[-] Error checking GPO local group membership: {e}")
            return

        names = {g: (scope.gpos[g].name if g in scope.gpos else g) for g in {gr.guid for gr in grants}}
        affected: Dict[Grant, List[str]] = {}
        uncertain: Dict[Grant, List[Tuple[str, str]]] = {}
        for grant in grants:
            if grant.replace:
                # __Members replaces the membership: the winning GPO decides. This GPO = 2,
                # other GPOs setting a broad group = 1, others = 0; only 2 counts for this grant.
                values = {g: (2 if g == grant.guid else int(b))
                          for g, b in members_by_group[grant.local_sid].items()}
                wanted = 2
            else:
                values, wanted = {grant.guid: 1}, 1
            gpo_name = scope.gpos[grant.guid].name if grant.guid in scope.gpos else None
            hit, unsure = [], []
            for computer in computers:
                result = scope.effective_value(computer, values)
                name = computer.get('sAMAccountName') or computer['distinguishedName']
                is_dc = bool(int(computer.get('userAccountControl') or 0) & 0x2000)
                label = f"{name} (domain controller)" if is_dc else name
                if result.status == 'configured' and result.value == wanted:
                    if grant.targeted:
                        unsure.append((label, 'GPP item-level targeting'))
                    else:
                        hit.append(label)
                elif result.status in ('uncertain', 'conflict') and gpo_name in result.gpos:
                    unsure.append((label, result.reason))
            affected[grant] = sorted(hit)
            uncertain[grant] = sorted(unsure)

        self._report(grants, names, affected, uncertain, linked)

    def _report(self, grants, names, affected, uncertain, linked):
        def describe(grant: Grant) -> str:
            group = LOCAL_GROUPS[grant.local_sid][0]
            return f"GPO '{names[grant.guid]}': {grant.principal} -> {group} ({grant.source})"

        admin = [g for g in grants if LOCAL_GROUPS[g.local_sid][1] == 'admin' and affected[g]]
        logon = [g for g in grants if LOCAL_GROUPS[g.local_sid][1] == 'logon' and affected[g]]
        verify = [g for g in grants if uncertain[g]]
        unused = [g for g in grants if not affected[g] and not uncertain[g]]

        def block(selection):
            lines = []
            for g in selection:
                dcs = [c for c in affected[g] if c.endswith('(domain controller)')]
                lines.append(f"{describe(g)} - applies to {len(affected[g])} computer(s)"
                             + (f", including {len(dcs)} domain controller(s)" if dcs else ''))
                lines += [f"    {c}" for c in affected[g]]
                lines.append('')
            return lines

        if admin:
            total = len({c for g in admin for c in affected[g]})
            dc_hit = any(c.endswith('(domain controller)') for g in admin for c in affected[g])
            self.logger.finding(f"GPO adds broad groups to privileged local groups on {total} computer(s)"
                                + (" - including domain controllers" if dc_hit else ''))
            write_lines(block(admin) + [
                "Every member of these groups is a local administrator (or equivalent) on the listed",
                "computers. Backup Operators can read any file and the registry (SAM/SECURITY hives);",
                "Hyper-V Administrators control the virtual machines. On a domain controller the local",
                "Administrators group is the domain's built-in Administrators group, which means",
                "control of the domain.",
                "",
                "Recommendation: remove the broad group from the GPO and add only dedicated admin",
                "groups (for example through Windows LAPS and a tiered admin model)."],
                self.output_paths['findings'] / 'gpo_local_admin_broad_groups.txt')

        if logon:
            self.logger.warning(f"[!] GPO gives broad groups remote logon (RDP/WinRM) via local groups on "
                                f"{len({c for g in logon for c in affected[g]})} computer(s) - review")
            write_lines(block(logon) + [
                "Remote Desktop Users / Remote Management Users allow remote logon. On servers this",
                "lets any member log on interactively, which exposes cached credentials and local",
                "privilege escalation paths. Review whether this is intended per computer."],
                self.output_paths['checks'] / 'gpo_local_logon_broad_groups.txt')

        if verify:
            self.logger.warning(f"[!] Scope of {len(verify)} GPO local group setting(s) couldn't be determined "
                                "(WMI filter, site link, item-level targeting) - verify manually")
            lines = []
            for g in verify:
                lines.append(describe(g))
                lines += [f"    {c}: {reason}" for c, reason in uncertain[g]]
                lines.append('')
            write_lines(lines, self.output_paths['checks'] / 'gpo_local_groups_verify.txt')

        if unused:
            write_lines(["GPOs that add broad groups to privileged local groups but apply to no enabled",
                         "computer (not linked, disabled link, security filtering or overridden):", ""] +
                        [describe(g) + ('' if g.guid in linked else ' [not linked]') for g in unused],
                        self.output_paths['data'] / 'gpo_local_groups_not_applied.txt')

        if not admin and not logon and not verify:
            self.logger.success("[+] GPOs adding broad groups to privileged local groups don't apply "
                                "to any enabled computer")
