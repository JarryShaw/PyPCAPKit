# -*- coding: utf-8 -*-
"""The DHCP options with no per-entry handler (#3008).

The ``dhcp-option`` family of :file:`examples/generators/option_families/dhcp.py`. Each
code reaches the generic reader, :meth:`DHCP._read_opt_unknown
<pcapkit.protocols.application.dhcp.protocol.DHCP._read_opt_unknown>`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class DHCPCodesTests(_ledger.CodesLedger):
    """DHCP option codes."""

    FAMILY_MODULE = 'dhcp'

    UNDISSECTED = {
        'dhcp-option': (
            'Vendor_Specific',
            'Class_Id',
            'NetWare_IP_Domain',
            'NetWare_IP_Option',
            'Directory_Agent',
            'Service_Scope',
            'Rapid_Commit',
            'iSNS',
            'NDS_Servers',
            'NDS_Tree_Name',
            'NDS_Context',
            'BCMCS_Controller_Domain_Name_list',
            'BCMCS_Controller_IPv4_address_option',
            'Authentication',
            'client_last_transaction_time_option',
            'associated_ip_option',
            'LDAP',
            'User_Auth',
            'GEOCONF_CIVIC',
            'OPTION_DHCP4O6_S46_SADDR',
            'Netinfo_Address',
            'Netinfo_Tag',
            'Name_Service_Search',
            'SIP_Servers_DHCP_Option',
            'CCC',
            'GeoConf_Option',
            'OPTION_PANA_AGENT',
            'OPTION_V4_LOST',
            'OPTION_CAPWAP_AC_V4',
            'OPTION_IPv4_Address_MoS',
            'OPTION_IPv4_FQDN_MoS',
            'SIP_UA_Configuration_Service_Domains',
            'OPTION_IPv4_Address_ANDSF',
            'OPTION_V4_SZTP_REDIRECT',
            'GeoLoc',
            'FORCERENEW_NONCE_CAPABLE',
            'RDNSS_Selection',
            'OPTION_V4_DOTS_RI',
            'OPTION_V4_DOTS_ADDRESS',
            'TFTP_server_address',
            'status_code',
            'base_time',
            'start_time_of_state',
            'query_start_time',
            'query_end_time',
            'dhcp_state',
            'data_source',
            'OPTION_V4_PCP_SERVER',
            'OPTION_V4_PORTPARAMS',
            'OPTION_MUD_URL_V4',
            'OPTION_V4_DNR',
            'Etherboot_175',
            'IP_Telephone',
            'Etherboot_177',
            'PXELINUX_Magic',
            'Configuration_File',
            'Path_Prefix',
            'Reboot_Time',
            'OPTION_6RD',
            'OPTION_V4_ACCESS_DOMAIN',
            'Subnet_Allocation_Option',
            'Virtual_Subnet_Selection_Option',
        ),
    }
    FORMATLESS = {
        'dhcp-option': {
            'REMOVED_Unassigned_84': 'IANA BOOTP Vendor Extensions and DHCP Options: REMOVED/Unassigned',
            'REMOVED_Unassigned_96': 'IANA BOOTP Vendor Extensions and DHCP Options: REMOVED/Unassigned',
            'REMOVED_Unassigned_110': 'IANA BOOTP Vendor Extensions and DHCP Options: REMOVED/Unassigned',
            'Unassigned_111': 'IANA BOOTP Vendor Extensions and DHCP Options: Unassigned',
            'REMOVED_Unassigned_115': 'IANA BOOTP Vendor Extensions and DHCP Options: REMOVED/Unassigned',
            'Removed_Unassigned_126': 'IANA BOOTP Vendor Extensions and DHCP Options: Removed/Unassigned',
            'Removed_Unassigned_127': 'IANA BOOTP Vendor Extensions and DHCP Options: Removed/Unassigned',
            'PXE_undefined_128': 'RFC 4578 section 2.4: PXE - undefined (vendor specific)',
            'PXE_undefined_129': 'RFC 4578 section 2.4: PXE - undefined (vendor specific)',
            'PXE_undefined_130': 'RFC 4578 section 2.4: PXE - undefined (vendor specific)',
            'PXE_undefined_131': 'RFC 4578 section 2.4: PXE - undefined (vendor specific)',
            'PXE_undefined_132': 'RFC 4578 section 2.4: PXE - undefined (vendor specific)',
            'PXE_undefined_133': 'RFC 4578 section 2.4: PXE - undefined (vendor specific)',
            'PXE_undefined_134': 'RFC 4578 section 2.4: PXE - undefined (vendor specific)',
            'PXE_undefined_135': 'RFC 4578 section 2.4: PXE - undefined (vendor specific)',
            'Unassigned_149': 'IANA BOOTP Vendor Extensions and DHCP Options: Unassigned',
            'Unassigned_160': 'IANA BOOTP Vendor Extensions and DHCP Options: Unassigned',
        },
    }

    def handled(self, label: 'str') -> 'set[Any]':
        """Pad and End as well: one octet each, read by the option list itself (RFC 2132, section 3)."""
        from pcapkit.const.dhcp.option import Option

        return super().handled(label) | {Option.Pad, Option.End}
