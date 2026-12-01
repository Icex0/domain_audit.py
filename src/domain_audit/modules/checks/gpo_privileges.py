"""Dangerous user rights (privileges) granted by GPO, per computer.

GPOs assign user rights in [Privilege Rights] of the Machine GptTmpl.inf. A
GPO-defined right replaces the computer's local assignment, and when several
GPOs define it the one with the highest precedence wins, so the effective
holders are evaluated per computer with utils.gpo_scope (via DCUserRights).

The rights below give administrator or SYSTEM-level access to whoever holds
them (token manipulation, reading/writing any file, loading drivers, ...).
Windows grants them only to Administrators, SYSTEM and service accounts by
default. Rights not defined by any GPO keep the local default and aren't
reported.
"""

from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Set, Tuple

from ...utils.logger import get_logger
from ...utils.ldap import LDAPConnection
from ...utils.output import write_lines
from ...utils.sysvol import has_credentials
from ...utils.user_rights import DCUserRights
from .gpo_local_groups import BROAD_DOMAIN_RIDS, BROAD_WELL_KNOWN

DANGEROUS_RIGHTS = {
    'SeDebugPrivilege': 'debug programs (read LSASS memory, inject into SYSTEM processes)',
    'SeImpersonatePrivilege': 'impersonate a client (SYSTEM via potato attacks)',
    'SeAssignPrimaryTokenPrivilege': 'replace a process token (SYSTEM via potato attacks)',
    'SeTcbPrivilege': 'act as part of the operating system',
    'SeCreateTokenPrivilege': 'create arbitrary access tokens',
    'SeBackupPrivilege': 'read any file and registry hive (SAM/SECURITY, NTDS.dit on DCs)',
    'SeRestorePrivilege': 'write any file and registry key',
    'SeTakeOwnershipPrivilege': 'take ownership of any object',
    'SeLoadDriverPrivilege': 'load kernel drivers',
    'SeManageVolumePrivilege': 'raw volume access (read any file)',
    'SeRelabelPrivilege': 'change integrity labels of objects',
    'SeSystemEnvironmentPrivilege': 'modify firmware environment values',
    'SeSecurityPrivilege': 'manage auditing and the security log',
    'SeTrustedCredManAccessPrivilege': 'access Credential Manager as a trusted caller',
    'SeEnableDelegationPrivilege': 'configure unconstrained delegation (on DCs: domain compromise)',
    'SeSyncAgentPrivilege': 'synchronize directory data (on DCs: read all objects and attributes)',
}

# Default holders of these rights that are not "normal users"
DEFAULT_SIDS = {
    'S-1-5-32-544',  # Administrators
    'S-1-5-18', 'S-1-5-19', 'S-1-5-20',  # SYSTEM, LOCAL SERVICE, NETWORK SERVICE
    'S-1-5-6',       # SERVICE
    'S-1-5-9',       # Enterprise Domain Controllers
    # Backup/Account/Server/Print Operators hold some of these rights on DCs by default; they're
    # admin-equivalent groups whose non-admin members the privileged groups check reports
    'S-1-5-32-551', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550',
    'S-1-5-32-568',  # IIS_IUSRS (SeImpersonate by default)
    'S-1-5-83-0',    # NT VIRTUAL MACHINE\Virtual Machines
}
DEFAULT_PREFIXES = ('S-1-5-80-', 'S-1-5-82-', 'S-1-5-90-', 'S-1-5-96-')  # NT SERVICE, AppPools, DWM, UMFD


class GPOPrivilegesChecker:
    """Reports dangerous user rights that GPOs grant to broad groups or non-admin principals."""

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

    def _broad(self, domain_sid: str) -> Dict[str, str]:
        broad = dict(BROAD_WELL_KNOWN)
        broad.update({f"{domain_sid}-{rid}": name for rid, name in BROAD_DOMAIN_RIDS.items()})
        return broad

    def check_gpo_privileges(self):
        self.logger.info("---Checking dangerous user rights granted by GPO---")
        if not has_credentials(self.username, self.password, self.hashes):
            self.logger.warning("[!] GPO privileges check requires SMB credentials")
            return
        try:
            rights = DCUserRights(self.ldap, self.logger, self.domain, self.username, self.password, self.hashes)
            gpo_rights = rights._load_gpo_rights()
            defined = [r for r in DANGEROUS_RIGHTS if any(r.lower() in v for v in gpo_rights.values())]
            if not defined:
                self.logger.success("[+] No GPO defines any of the dangerous user rights (local defaults apply)")
                return
            computers = self.ldap.query(
                search_base=self.base_dn,
                search_filter='(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))',
                attributes=['sAMAccountName', 'distinguishedName', 'objectSid', 'primaryGroupID',
                            'userAccountControl'])
            broad = self._broad(rights.admins.domain_sid)
        except Exception as e:
            self.logger.error(f"[-] Error reading GPO user rights: {e}")
            return

        # (right, principal description) -> computers; one classification per distinct GPO value
        broad_hits: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
        other_hits: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
        sources: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
        verify: Dict[str, Set[str]] = defaultdict(set)  # 'right - reason' -> computers
        classified: Dict[str, Tuple[List[str], List[str]]] = {}

        for right in defined:
            for computer in computers:
                name = computer.get('sAMAccountName') or computer['distinguishedName']
                if int(computer.get('userAccountControl') or 0) & 0x2000:
                    name += ' (domain controller)'
                try:
                    res = rights.gpo_value(computer, right)
                except Exception as e:
                    verify[f"{right} - could not evaluate ({e})"].add(name)
                    continue
                if res.status in ('conflict', 'uncertain'):
                    verify[f"{right} - {res.status}: {res.reason} ({', '.join(res.gpos)})"].add(name)
                    continue
                if res.status != 'configured':
                    continue
                if res.value not in classified:
                    sids = {s for s in rights.resolve(res.value)
                            if s not in DEFAULT_SIDS and not s.startswith(DEFAULT_PREFIXES)}
                    b = [f"{broad[s]} ({s})" for s in sorted(sids) if s in broad]
                    o = rights.non_admin_principals(sids - set(broad))
                    classified[res.value] = (b, o)
                b, o = classified[res.value]
                for principal in b:
                    broad_hits[(right, principal)].add(name)
                    sources[(right, principal)].update(res.gpos)
                for principal in o:
                    other_hits[(right, principal)].add(name)
                    sources[(right, principal)].update(res.gpos)

        def block(hits):
            lines = []
            for (right, principal), names in sorted(hits.items()):
                dcs = [n for n in names if n.endswith('(domain controller)')]
                lines.append(f"{right} -> {principal}: {len(names)} computer(s)"
                             + (f", including {len(dcs)} domain controller(s)" if dcs else '')
                             + f"  [GPO: {', '.join(sorted(sources[(right, principal)]))}]")
                lines.append(f"    {DANGEROUS_RIGHTS[right]}")
                lines += [f"    {n}" for n in sorted(names)]
                lines.append('')
            return lines

        if broad_hits:
            total = len(set().union(*broad_hits.values()))
            self.logger.finding(f"GPO grants dangerous user rights to broad groups on {total} computer(s)")
            write_lines(block(broad_hits) + [
                "Every member of these groups holds a right that gives administrator or SYSTEM-level",
                "access on the listed computers. Windows grants these rights only to Administrators,",
                "SYSTEM and service accounts by default.",
                "",
                "Recommendation: remove the broad groups from the user right in the GPO."],
                self.output_paths['findings'] / 'gpo_dangerous_privileges_broad.txt')

        if other_hits:
            self.logger.warning(f"[!] GPO grants dangerous user rights to {len({p for _, p in other_hits})} "
                                "non-admin principal(s) - review whether each is intended")
            write_lines(block(other_hits) + [
                "These non-admin accounts or groups effectively have administrator or SYSTEM-level",
                "access on the listed computers. Service accounts sometimes need a right such as",
                "SeImpersonatePrivilege or SeBackupPrivilege; confirm each one is needed and protect",
                "those accounts like administrators."],
                self.output_paths['checks'] / 'gpo_dangerous_privileges_nonadmin.txt')

        if verify:
            self.logger.warning(f"[!] GPO user rights couldn't be evaluated for "
                                f"{len(set().union(*verify.values()))} computer(s) - verify manually")
            lines = []
            for key, names in sorted(verify.items()):
                lines += [f"{key}: {len(names)} computer(s)"] + [f"    {n}" for n in sorted(names)] + ['']
            write_lines(lines, self.output_paths['checks'] / 'gpo_privileges_verify.txt')

        if not broad_hits and not other_hits and not verify:
            self.logger.success("[+] GPO-defined dangerous user rights are only granted to admins and service accounts")
