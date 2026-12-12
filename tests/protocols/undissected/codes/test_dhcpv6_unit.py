# -*- coding: utf-8 -*-
"""The DHCPv6 options with no per-entry handler (#3008).

The ``dhcpv6-option`` family of :file:`examples/generators/option_families/dhcpv6.py`.
Each code reaches the generic reader, :meth:`DHCPv6._read_opt_unknown
<pcapkit.protocols.application.dhcpv6.protocol.DHCPv6._read_opt_unknown>`. Those a
specification lays out are #3601's to decode.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class DHCPv6CodesTests(_ledger.CodesLedger):
    """DHCPv6 option codes."""

    FAMILY_MODULE = 'dhcpv6'

    UNDISSECTED = {
        'dhcpv6-option': (
            'OPTION_GEOCONF_CIVIC',
            'OPTION_MIP6_HNIDF',
            'OPTION_MIP6_VDINF',
            'OPTION_V6_LOST',
            'OPTION_IPv6_Address_MoS',
            'OPTION_IPv6_FQDN_MoS',
            'OPTION_V6_ACCESS_DOMAIN',
            'OPTION_SIP_UA_CS_LIST',
            'OPT_BOOTFILE_PARAM',
            'OPTION_GEOLOCATION',
            'OPTION_ERP_LOCAL_DOMAIN_NAME',
            'OPTION_RSOO',
            'OPTION_PD_EXCLUDE',
            'OPTION_VSS',
            'OPTION_MIP6_IDINF',
            'OPTION_MIP6_UDINF',
            'OPTION_MIP6_HNP',
            'OPTION_MIP6_HAA',
            'OPTION_MIP6_HAF',
            'OPTION_RDNSS_SELECTION',
            'OPTION_KRB_PRINCIPAL_NAME',
            'OPTION_KRB_REALM_NAME',
            'OPTION_KRB_DEFAULT_REALM_NAME',
            'OPTION_KRB_KDC',
            'OPTION_RADIUS',
            'OPTION_ADDRSEL',
            'OPTION_ADDRSEL_TABLE',
            'OPTION_V6_PCP_SERVER',
            'OPTION_S46_RULE',
            'OPTION_S46_BR',
            'OPTION_S46_DMR',
            'OPTION_S46_V4V6BIND',
            'OPTION_S46_PORTPARAMS',
            'OPTION_S46_CONT_MAPE',
            'OPTION_S46_CONT_MAPT',
            'OPTION_S46_CONT_LW',
            'OPTION_4RD',
            'OPTION_4RD_MAP_RULE',
            'OPTION_4RD_NON_MAP_RULE',
            'OPTION_MPL_PARAMETERS',
            'OPTION_ANI_ATT',
            'OPTION_ANI_NETWORK_NAME',
            'OPTION_ANI_AP_NAME',
            'OPTION_ANI_AP_BSSID',
            'OPTION_ANI_OPERATOR_ID',
            'OPTION_ANI_OPERATOR_REALM',
            'OPTION_S46_PRIORITY',
            'OPTION_V6_PREFIX64',
            'OPTION_V6_SZTP_REDIRECT',
            'OPTION_S46_BIND_IPV6_PREFIX',
            'OPTION_IA_LL',
            'OPTION_LLADDR',
            'OPTION_SLAP_QUAD',
            'OPTION_V6_DOTS_RI',
            'OPTION_V6_DOTS_ADDRESS',
            'OPTION_IPv6_Address_ANDSF',
            'OPTION_V6_DNR',
            'OPTION_REGISTERED_DOMAIN',
            'OPTION_FORWARD_DIST_MANAGER',
            'OPTION_REVERSE_DIST_MANAGER',
            'OPTION_IA_SRV6_LOCATOR',
            'OPTION_IALOCATOR',
        ),
    }
    FORMATLESS = {
        'dhcpv6-option': {
            'Reserved_0': 'IANA DHCPv6 Option Codes: Reserved',
            'Unassigned_10': 'IANA DHCPv6 Option Codes: Unassigned',
            'Unassigned_35': 'IANA DHCPv6 Option Codes: Unassigned',
        },
    }
