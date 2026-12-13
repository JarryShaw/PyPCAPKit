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
            'OPTION_V6_LOST',
            'OPTION_V6_ACCESS_DOMAIN',
            'OPTION_SIP_UA_CS_LIST',
            'OPT_BOOTFILE_PARAM',
            'OPTION_GEOLOCATION',
            'OPTION_ERP_LOCAL_DOMAIN_NAME',
            'OPTION_RSOO',
            'OPTION_PD_EXCLUDE',
            'OPTION_VSS',
            'OPTION_RDNSS_SELECTION',
            'OPTION_KRB_PRINCIPAL_NAME',
            'OPTION_KRB_REALM_NAME',
            'OPTION_KRB_DEFAULT_REALM_NAME',
            'OPTION_KRB_KDC',
            'OPTION_RADIUS',
            'OPTION_ADDRSEL',
            'OPTION_ADDRSEL_TABLE',
            'OPTION_V6_PCP_SERVER',
            'OPTION_MPL_PARAMETERS',
            'OPTION_V6_PREFIX64',
            'OPTION_V6_SZTP_REDIRECT',
            'OPTION_SLAP_QUAD',
            'OPTION_IPv6_Address_ANDSF',
            'OPTION_V6_DNR',
        ),
    }
    FORMATLESS = {
        'dhcpv6-option': {
            'Reserved_0': 'IANA DHCPv6 Option Codes: Reserved',
            'Unassigned_10': 'IANA DHCPv6 Option Codes: Unassigned',
            'Unassigned_35': 'IANA DHCPv6 Option Codes: Unassigned',
        },
    }
