# -*- coding: utf-8 -*-
"""The DNS RR types and EDNS options with no per-entry handler (#3008).

The ``dns-rdata`` and ``dns-option`` families of
:file:`examples/generators/option_families/dns.py`. Each code reaches the generic
reader, :meth:`DNS._read_rdata_unknown
<pcapkit.protocols.application.dns.protocol.DNS._read_rdata_unknown>` or
:meth:`DNS._read_opt_unknown <pcapkit.protocols.application.dns.protocol.DNS._read_opt_unknown>`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class DNSCodesTests(_ledger.CodesLedger):
    """DNS RR types and EDNS option codes."""

    FAMILY_MODULE = 'dns'

    UNDISSECTED = {
        'dns-rdata': (
            'MD',
            'MF',
            'MB',
            'MG',
            'MR',
            'NULL',
            'WKS',
            'HINFO',
            'MINFO',
            'RP',
            'AFSDB',
            'X25',
            'ISDN',
            'RT',
            'NSAP',
            'NSAP_PTR',
            'SIG',
            'KEY',
            'PX',
            'GPOS',
            'LOC',
            'NXT',
            'EID',
            'NIMLOC',
            'ATMA',
            'NAPTR',
            'KX',
            'CERT',
            'A6',
            'DNAME',
            'SINK',
            'OPT',
            'APL',
            'DS',
            'SSHFP',
            'IPSECKEY',
            'RRSIG',
            'NSEC',
            'DNSKEY',
            'DHCID',
            'NSEC3',
            'NSEC3PARAM',
            'TLSA',
            'SMIMEA',
            'DELEGPARAM',
            'HIP',
            'NINFO',
            'RKEY',
            'TALINK',
            'CDS',
            'CDNSKEY',
            'OPENPGPKEY',
            'CSYNC',
            'ZONEMD',
            'SVCB',
            'HTTPS',
            'DSYNC',
            'HHIT',
            'BRID',
            'UNECE',
            'ISO',
            'SPF',
            'NID',
            'L32',
            'L64',
            'LP',
            'EUI48',
            'EUI64',
            'NXNAME',
            'TKEY',
            'TSIG',
            'IXFR',
            'AXFR',
            'MAILB',
            'MAILA',
            'ANY',
            'URI',
            'AVC',
            'DOA',
            'AMTRELAY',
            'RESINFO',
            'WALLET',
            'CLA',
            'IPN',
            'AIDISCA',
            'AIINDEX',
            'TA',
            'DLV',
            'DELEG',
        ),
        'dns-option': (
            'LLQ',
            'Update_Lease',
            'NSID',
            'Reserved_4',
            'DAU',
            'DHU',
            'N3U',
            'EDNS_EXPIRE',
            'Padding',
            'CHAIN',
            'edns_key_tag',
            'EDNS_Client_Tag',
            'EDNS_Server_Tag',
            'Report_Channel',
            'ZONEVERSION',
            'MQTYPE_Query',
            'MQTYPE_Response',
            'EDE_EXTRA_TEXT_LANGUAGE',
            'FILTERING_CONTACT',
            'FILTERING_ORGANIZATION',
            'FILTERING_DB',
            'Structured_DNS_Error',
            'Umbrella_Ident',
            'DeviceID',
        ),
    }
    FORMATLESS = {
        'dns-rdata': {
            'Reserved_0': 'IANA DNS Resource Record (RR) TYPEs: Reserved',
            'UINFO': 'IANA DNS Resource Record (RR) TYPEs: IANA-Reserved',
            'UID': 'IANA DNS Resource Record (RR) TYPEs: IANA-Reserved',
            'GID': 'IANA DNS Resource Record (RR) TYPEs: IANA-Reserved',
            'UNSPEC': 'IANA DNS Resource Record (RR) TYPEs: IANA-Reserved',
            'Reserved_65535': 'IANA DNS Resource Record (RR) TYPEs: Reserved',
        },
        'dns-option': {
            'Reserved_0': 'IANA DNS EDNS0 Option Codes (OPT): Reserved',
            'Reserved_for_future_expansion': 'IANA DNS EDNS0 Option Codes (OPT): Reserved for future expansion',
        },
    }
