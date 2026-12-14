# -*- coding: utf-8 -*-
"""The EAP method types with no per-entry handler (#2974).

The ``eap-type`` family of :file:`examples/generators/option_families/eap.py`. A
method type with no Type-Data decoder keeps its Type-Data as raw octets.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class EAPCodesTests(_ledger.CodesLedger):
    """EAP method types."""

    FAMILY_MODULE = 'eap'

    UNDISSECTED = {
        'eap-type': (
            'RSA_Public_Key_Authentication',
            'DSS_Unilateral',
            'KEA',
            'KEA_VALIDATE',
            'EAP_TLS',
            'Defender_Token',
            'RSA_Security_SecurID_EAP',
            'Arcot_Systems_EAP',
            'EAP_Cisco_Wireless',
            'GSM_Subscriber_Identity_Modules',
            'SRP_SHA1',
            'EAP_TTLS',
            'Remote_Access_Service',
            'EAP_AKA_Authentication',
            'EAP_3Com_Wireless',
            'PEAP',
            'MS_EAP_Authentication',
            'Mutual_Authentication_w_Key_Exchange',
            'CRYPTOCard',
            'EAP_MSCHAP_V2',
            'DynamID',
            'Rob_EAP',
            'Protected_One_Time_Password',
            'MS_Authentication_TLV',
            'SentriNET',
            'EAP_Actiontec_Wireless',
            'Cogent_Systems_Biometrics_Authentication_EAP',
            'AirFortress_EAP',
            'EAP_HTTP_Digest',
            'SecureSuite_EAP',
            'DeviceConnect_EAP',
            'EAP_SPEKE',
            'EAP_MOBAC',
            'EAP_FAST',
            'ZoneLabs_EAP',
            'EAP_Link',
            'EAP_PAX',
            'EAP_PSK',
            'EAP_SAKE',
            'EAP_IKEv2',
            'EAP_AKA_prime',
            'EAP_GPSK',
            'EAP_pwd',
            'EAP_EKE_Version_1',
            'EAP_Method_Type_for_PT_EAP',
            'TEAP',
            'EAP_NOOB',
            'EAP_EDHOC',
        ),
    }
    FORMATLESS = {
        'eap-type': {
            'Reserved_0': 'IANA EAP Method Types: Reserved',
            'Allocated_7': 'IANA EAP Method Types: Allocated',
            'Allocated_8': 'IANA EAP Method Types: Allocated',
            'Unassigned_20': 'IANA EAP Method Types: Unassigned',
            'Experimental': 'RFC 3748 section 5.8: Experimental, of no fixed format or content',
        },
    }
