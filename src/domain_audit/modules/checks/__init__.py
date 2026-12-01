"""Security checks module for domain_audit."""

from typing import Dict
from pathlib import Path

from ...utils.logger import get_logger
from ...utils.ldap import LDAPConnection
from ...utils.targets import TargetFiles, TargetScope
from .domain import DomainChecker
from .password import PasswordChecker
from .laps import LAPSChecker
from .description import DescriptionChecker
from .roasting import RoastingChecker
from .delegation import DelegationChecker
from .user_attrs import UserAttrsChecker
from .outdated import OutdatedChecker
from .adidns import ADIDNSChecker
from .exchange import ExchangeChecker
from .adcs import ADCSChecker
from .network import NetworkChecker
from .ldap import LDAPChecker
from .trusts import TrustChecker
from .azure import AzureChecker
from .sccm import SCCMChecker
from .veeam import VeeamChecker
from .scom import SCOMChecker
from .smb_shares import SMBShareChecker
from .smb_reauth import SMBReauthChecker
from .bloodhound import BloodHoundChecker
from .sql import SQLChecker
from .privileged_groups import PrivilegedGroupsChecker
from .smb import SMBChecker
from .access import AccessChecker
from .wsus import WSUSChecker
from .dc_vulns import DCVulnsChecker
from .ntlm import NTLMChecker
from .llmnr import LLMNRChecker
from .gpo_local_groups import GPOLocalGroupsChecker
from .gpo_privileges import GPOPrivilegesChecker
from .netlogon_allowlist import NetlogonAllowListChecker
from .timeroast import TimeroastChecker
from .shares import FileShareChecker
from .dc_rdp import DCRDPChecker
from .badsuccessor import BadSuccessorChecker


# Available checks registry - maps check name to (description, checker_attr, method_name)
# Ordered by execution sequence in run_all_checks()
AVAILABLE_CHECKS = {
    'bloodhound': ('BloodHound data collection', 'bloodhound_checker', 'check_bloodhound'),
    'functional-level': ('Domain functional level check', 'domain_checker', 'check_functional_level'),
    'password-policy': ('Password policy checks', 'password_checker', 'check_password_policy'),
    'kerberos-policy': ('Kerberos policy checks', 'password_checker', 'check_kerberos_policy'),
    'fgpp': ('Fine-grained password policy', 'password_checker', 'check_fine_grained_password_policy'),
    'laps': ('LAPS configuration check', 'laps_checker', 'check_laps'),
    'descriptions': ('User/computer descriptions', 'description_checker', 'check_descriptions'),
    'roasting': ('Kerberoast/AS-REP roast', 'roasting_checker', 'check_roasting'),
    'delegation': ('Delegation configuration', 'delegation_checker', 'check_delegation'),
    'user-attrs': ('User attributes check', 'user_attrs_checker', 'check_user_attributes'),
    'privileged-groups': ('Privileged groups membership', 'privileged_groups_checker', 'check_privileged_groups'),
    'dc-rdp': ('Non-admin RDP logon rights on domain controllers', 'dc_rdp_checker', 'check_dc_rdp'),
    'badsuccessor': ('BadSuccessor: dMSA creation rights on OUs', 'badsuccessor_checker', 'check_badsuccessor'),
    'outdated': ('EOL OS, inactive/legacy objects, privileged accounts, KRBTGT', 'outdated_checker', 'run_all_checks'),
    'privileged-accounts': ('Privileged account hardening (Protected Users, delegation, KRBTGT/priv password age)', 'outdated_checker', 'check_privileged_accounts'),
    'legacy': ('Legacy access (Pre-Win2000 group/computers, anonymous logon, domain join)', 'outdated_checker', 'check_legacy'),
    'timeroast': ('Computer account hashes via NTP (Timeroasting), tested offline for the default password', 'timeroast_checker', 'check_timeroast'),
    'adidns': ('AD-integrated DNS', 'adidns_checker', 'check_adidns'),
    'exchange': ('Exchange configuration', 'exchange_checker', 'check_exchange'),
    'adcs': ('AD Certificate Services', 'adcs_checker', 'check_adcs'),
    'trusts': ('Domain trusts', 'trust_checker', 'check_trusts'),
    'azure': ('Azure/Entra Connect and AZUREADSSOACC', 'azure_checker', 'run_all_checks'),
    'sccm': ('SCCM/MECM configuration', 'sccm_checker', 'check_sccm'),
    'veeam': ('Veeam Backup & Replication server joined to the domain', 'veeam_checker', 'check_veeam'),
    'scom': ('SCOM management servers and SDK service accounts', 'scom_checker', 'check_scom'),
    'ldap': ('LDAP anonymous bind, signing and channel binding', 'ldap_checker', 'check_ldap'),
    'sysvol': ('SYSVOL/NETLOGON passwords (GPP cpassword/autologon, keywords)', 'file_share_checker', 'check_shares'),
    'spooler': ('Print Spooler on domain controllers', 'dc_vulns_checker', 'check_printspooler'),
    'ldap-anonymous-bind': ('LDAP anonymous (unauthenticated) bind check', 'ldap_checker', '_check_ldap_anonymous_bind'),
    'network': ('Network enumeration', 'network_checker', 'check_network'),
    'cve': ('CVE / NTLM reflection + WebClient (netexec enum_cve)', 'network_checker', 'check_webclient_cve'),
    'smb': ('SMB security checks', 'smb_checker', 'check_smb_access'),
    'smb-reauth': ('Enforced SMB signing bypass via cross-user re-auth (reauth_swap; needs --probe-user)', 'smb_reauth_checker', 'check_reauth_swap'),
    'domain-admin-sessions': ('Domain admin sessions on non-DCs', 'smb_checker', 'check_domain_admin_sessions'),
    'access': ('Access checks (SMB/RDP/WINRM/MSSQL)', 'access_checker', 'check_access'),
    'smb-shares': ('Shares readable/writable by the current user, credentials on MDT/WDS deployment shares', 'smb_share_checker', 'check_shares'),
    'sql': ('SQL Server enumeration', 'sql_checker', 'check_sql'),
    'wsus': ('WSUS HTTP configuration (MITM vulnerability)', 'wsus_checker', 'check_wsus'),
    'dc-vulns': ('DC vulnerabilities (Zerologon, NoPac)', 'dc_vulns_checker', 'check_dc_vulnerabilities'),
    'ntlm': ('NTLM security (NTLMv1 support, NTLM restrictions, LM hash storage)', 'ntlm_checker', 'check_ntlm'),
    'llmnr': ('LLMNR disabled by GPO (per computer)', 'llmnr_checker', 'check_llmnr'),
    'gpo-local-groups': ('Broad groups added to local Administrators/RDP groups by GPO (per computer)', 'gpo_local_groups_checker', 'check_gpo_local_groups'),
    'gpo-privileges': ('Dangerous user rights (SeDebug, SeImpersonate, SeBackup, ...) granted by GPO (per computer)', 'gpo_privileges_checker', 'check_gpo_privileges'),
    'netlogon-allowlist': ('Netlogon vulnerable channel allow-list on DCs (Onelogon)', 'netlogon_allowlist_checker', 'check_netlogon_allowlist'),
}


class SecurityChecker:
    """Main security checker that aggregates all check categories."""
    
    def __init__(self, ldap_conn: LDAPConnection, output_paths: Dict[str, Path],
                 domain: str = None, username: str = None, password: str = None,
                 hashes: str = None, bloodhound_options: str = "all",
                 skip_bloodhound: bool = False, skip_roasting: bool = False,
                 target_scope: TargetScope = None, probe_user: str = None,
                 probe_password: str = None, probe_hash: str = None):
        self.ldap = ldap_conn
        self.output_paths = output_paths
        self.logger = get_logger()
        self.domain = domain
        self.username = username
        self.password = password
        self.hashes = hashes
        self.bloodhound_options = bloodhound_options
        self.skip_bloodhound = skip_bloodhound
        self.skip_roasting = skip_roasting
        self.target_scope = target_scope or TargetScope.from_ldap(
            ldap_conn,
            None,
            self.logger,
            extra_targets=[ldap_conn.config.server],
        )
        self.target_files = TargetFiles(output_paths['data'], self.target_scope, self.logger)
        
        # Initialize sub-checkers
        self.domain_checker = DomainChecker(ldap_conn, output_paths)
        self.password_checker = PasswordChecker(ldap_conn, output_paths,
                                                  server=ldap_conn.config.server,
                                                  username=username, password=password,
                                                  domain=domain, hashes=hashes)
        self.laps_checker = LAPSChecker(ldap_conn, output_paths,
                                        server=ldap_conn.config.server,
                                        username=username, password=password,
                                        domain=domain, hashes=hashes)
        self.description_checker = DescriptionChecker(ldap_conn, output_paths)
        self.roasting_checker = RoastingChecker(
            ldap_conn, output_paths,
            domain=domain, username=username, password=password,
            hashes=hashes
        )
        self.delegation_checker = DelegationChecker(ldap_conn, output_paths)
        self.user_attrs_checker = UserAttrsChecker(ldap_conn, output_paths)
        self.outdated_checker = OutdatedChecker(ldap_conn, output_paths, domain=domain,
                                                username=username, password=password, hashes=hashes)
        self.adidns_checker = ADIDNSChecker(ldap_conn, output_paths, domain=domain, username=username,
                                            password=password, hashes=hashes)
        self.exchange_checker = ExchangeChecker(ldap_conn, output_paths)
        self.adcs_checker = ADCSChecker(ldap_conn, output_paths,
                                         server=ldap_conn.config.server,
                                         domain=domain, username=username,
                                         password=password, hashes=hashes)
        self.network_checker = NetworkChecker(ldap_conn, output_paths, server=ldap_conn.config.server,
                                              domain=domain, username=username,
                                              password=password, hashes=hashes,
                                              target_scope=self.target_scope,
                                              target_files=self.target_files)
        self.ldap_checker = LDAPChecker(ldap_conn, output_paths, server=ldap_conn.config.server,
                                         username=username, password=password, domain=domain, hashes=hashes)
        self.file_share_checker = FileShareChecker(ldap_conn, output_paths, domain=domain, username=username,
                                                   password=password, hashes=hashes)
        self.trust_checker = TrustChecker(ldap_conn, output_paths)
        self.azure_checker = AzureChecker(ldap_conn, output_paths)
        self.sccm_checker = SCCMChecker(ldap_conn, output_paths)
        self.veeam_checker = VeeamChecker(ldap_conn, output_paths)
        self.scom_checker = SCOMChecker(ldap_conn, output_paths)
        self.bloodhound_checker = BloodHoundChecker(ldap_conn, output_paths,
                                                     domain=domain, username=username,
                                                     password=password, hashes=hashes)
        self.sql_checker = SQLChecker(ldap_conn, output_paths,
                                       username=username, password=password, hashes=hashes,
                                       target_scope=self.target_scope,
                                       target_files=self.target_files)
        self.privileged_groups_checker = PrivilegedGroupsChecker(ldap_conn, output_paths)
        self.badsuccessor_checker = BadSuccessorChecker(ldap_conn, output_paths, domain=domain)
        self.dc_rdp_checker = DCRDPChecker(ldap_conn, output_paths, domain=domain,
                                           username=username, password=password, hashes=hashes)
        self.smb_checker = SMBChecker(ldap_conn, output_paths, domain=domain,
                                         username=username, password=password,
                                         hashes=hashes,
                                         target_files=self.target_files)
        self.access_checker = AccessChecker(ldap_conn, output_paths,
                                             domain=domain, username=username,
                                             password=password, hashes=hashes,
                                             target_files=self.target_files)
        self.smb_reauth_checker = SMBReauthChecker(ldap_conn, output_paths, domain=domain,
                                                   username=username, password=password, hashes=hashes,
                                                   probe_user=probe_user, probe_password=probe_password,
                                                   probe_hash=probe_hash, target_files=self.target_files)
        self.smb_share_checker = SMBShareChecker(ldap_conn, output_paths, domain=domain,
                                                 username=username, password=password, hashes=hashes,
                                                 target_files=self.target_files)
        self.wsus_checker = WSUSChecker(ldap_conn, output_paths,
                                         server=ldap_conn.config.server,
                                         domain=domain, username=username,
                                         password=password, hashes=hashes)
        self.dc_vulns_checker = DCVulnsChecker(ldap_conn, output_paths,
                                                domain=domain, username=username,
                                                password=password, hashes=hashes)
        self.ntlm_checker = NTLMChecker(ldap_conn, output_paths,
                                         server=ldap_conn.config.server,
                                         domain=domain, username=username,
                                         password=password, hashes=hashes)
        self.llmnr_checker = LLMNRChecker(ldap_conn, output_paths, domain=domain, username=username,
                                          password=password, hashes=hashes)
        self.gpo_local_groups_checker = GPOLocalGroupsChecker(ldap_conn, output_paths, domain=domain, username=username,
                                                              password=password, hashes=hashes)
        self.gpo_privileges_checker = GPOPrivilegesChecker(ldap_conn, output_paths, domain=domain, username=username,
                                                           password=password, hashes=hashes)
        self.netlogon_allowlist_checker = NetlogonAllowListChecker(ldap_conn, output_paths, domain=domain,
                                                                   username=username, password=password,
                                                                   hashes=hashes)
        self.timeroast_checker = TimeroastChecker(ldap_conn, output_paths)
    
    def run_all_checks(self):
        """Run all Phase 4 and 5 security checks."""
        # BloodHound collection first (before any other checks)
        if not self.skip_bloodhound:
            self._warn_if_bloodhound_cannot_enforce_exclusions()
            self.bloodhound_checker.check_bloodhound(self.bloodhound_options)
        
        self.logger.section("SECURITY CHECKS - PART 1")
        
        # Domain checks
        self.domain_checker.check_functional_level()
        
        # Password policy checks
        self.password_checker.check_password_policy()
        self.password_checker.check_kerberos_policy()
        self.password_checker.check_fine_grained_password_policy()
        
        # LAPS checks
        self.laps_checker.check_laps()
        
        # NTLM security checks
        self.ntlm_checker.check_ntlm()
        self.llmnr_checker.check_llmnr()
        self.gpo_local_groups_checker.check_gpo_local_groups()
        self.gpo_privileges_checker.check_gpo_privileges()
        self.netlogon_allowlist_checker.check_netlogon_allowlist()
        
        # Phase 5 checks
        self.logger.section("SECURITY CHECKS - PART 2")
        self.description_checker.check_descriptions()
        if not self.skip_roasting:
            self.roasting_checker.check_roasting()
        self.delegation_checker.check_delegation()
        self.user_attrs_checker.check_user_attributes()
        self.privileged_groups_checker.check_privileged_groups()
        self.dc_rdp_checker.check_dc_rdp()
        self.badsuccessor_checker.check_badsuccessor()
        
        # Phase 6 checks
        self.logger.section("SECURITY CHECKS - PART 3")
        self.outdated_checker.run_all_checks()
        self.timeroast_checker.check_timeroast()
        
        # Phase 7 checks
        self.logger.section("SECURITY CHECKS - PART 4")
        self.adidns_checker.check_adidns()
        self.exchange_checker.check_exchange()
        self.adcs_checker.check_adcs()
        
        # Phase 7 checks
        self.logger.section("SECURITY CHECKS - PART 5")
        self.trust_checker.check_trusts()
        self.azure_checker.run_all_checks()
        self.sccm_checker.check_sccm()
        self.veeam_checker.check_veeam()
        self.scom_checker.check_scom()
        self.wsus_checker.check_wsus()
        
        # Phase 8 checks
        self.logger.section("SECURITY CHECKS - PART 6")
        self.ldap_checker.check_ldap()
        self.file_share_checker.check_shares()
        self.dc_vulns_checker.check_printspooler()
        
        # Phase 9 checks
        self.logger.section("SECURITY CHECKS - PART 7")
        self.network_checker.check_network()
        
        # SMB access checks (runs after network scan identifies SMB hosts)
        self.smb_checker.check_smb_access()
        self.smb_checker.check_domain_admin_sessions()
        self.smb_reauth_checker.check_reauth_swap()
        
        # Phase 12 checks
        self.logger.section("SECURITY CHECKS - PART 8")
        self.access_checker.check_access()
        self.smb_share_checker.check_shares()
        self.sql_checker.check_sql()
        
        # DC vulnerability checks
        self.dc_vulns_checker.check_dc_vulnerabilities()
    
    def run_check(self, check_name: str, **kwargs) -> bool:
        """Run a specific check by name.
        
        Returns True if check was found and executed, False otherwise.
        """
        if check_name not in AVAILABLE_CHECKS:
            self.logger.error(f"[-] Unknown check: {check_name}")
            return False
        
        description, checker_attr, method_name = AVAILABLE_CHECKS[check_name]
        checker = getattr(self, checker_attr, None)
        
        if not checker:
            self.logger.error(f"[-] Checker not initialized: {checker_attr}")
            return False
        
        method = getattr(checker, method_name, None)
        if not method:
            self.logger.error(f"[-] Method not found: {method_name}")
            return False
        
        self.logger.info(f"Running check: {check_name} - {description}")
        
        # Special handling for bloodhound which needs options
        if check_name == 'bloodhound':
            self._warn_if_bloodhound_cannot_enforce_exclusions()
            method(kwargs.get('bloodhound_options', 'all'))
        else:
            method()
        
        return True
    
    @staticmethod
    def list_checks() -> Dict[str, str]:
        """Return dict of available check names and descriptions."""
        return {name: info[0] for name, info in AVAILABLE_CHECKS.items()}

    def _warn_if_bloodhound_cannot_enforce_exclusions(self):
        if self.target_scope.has_non_dc_target_limits():
            self.logger.warning(
                "[!] --include-ip/--exclude-ip is not enforced for BloodHound because netexec "
                "does not expose a BloodHound target exclusion flag"
            )


__all__ = [
    'SecurityChecker',
    'DomainChecker', 'PasswordChecker', 'LAPSChecker',
    'DescriptionChecker', 'RoastingChecker', 'DelegationChecker', 'UserAttrsChecker',
    'OutdatedChecker', 'ADIDNSChecker', 'ExchangeChecker', 'ADCSChecker',
    'NetworkChecker', 'LDAPChecker', 'TrustChecker', 'AzureChecker', 'SCCMChecker',
    'BloodHoundChecker', 'SQLChecker', 'PrivilegedGroupsChecker', 'SMBChecker',
    'AccessChecker', 'WSUSChecker', 'DCVulnsChecker', 'NTLMChecker', 'DCRDPChecker', 'BadSuccessorChecker',
    'LLMNRChecker', 'FileShareChecker'
]
