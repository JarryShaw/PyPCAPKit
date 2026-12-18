# -*- coding: utf-8 -*-
"""The RSVP Message Types and Class-Nums with no per-entry handler (#2985).

The ``rsvp-message`` and ``rsvp-object`` families of
:file:`examples/generators/option_families/rsvp.py`. Each code reaches the generic
reader: :meth:`RSVP._read_msg_unknown
<pcapkit.protocols.application.rsvp.protocol.RSVP._read_msg_unknown>`, which keeps the
body as octets, or :meth:`RSVP._read_obj_unknown
<pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_unknown>`, which keeps the
contents so.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class RSVPCodesTests(_ledger.CodesLedger):
    """RSVP Message Types and Class-Nums."""

    FAMILY_MODULE = 'rsvp'

    UNDISSECTED = {
        'rsvp-message': (
            'DREQ', 'DREP', 'ResvTearConfirm', 'Bundle', 'ACK', 'Srefresh', 'Hello', 'Notify_Message',
            'Integrity_Challenge', 'Integrity_Response', 'RecoveryPath', 'DSBM_willing', 'I_AM_DSBM',
        ),
        'rsvp-object': (
            'INTEGRITY', 'ERROR_SPEC', 'SCOPE', 'STYLE', 'FLOWSPEC', 'FILTER_SPEC', 'SENDER_TEMPLATE',
            'SENDER_TSPEC', 'ADSPEC', 'POLICY_DATA', 'RESV_CONFIRM', 'RSVP_LABEL', 'HOP_COUNT',
            'STRICT_SOURCE_ROUTE', 'LABEL_REQUEST', 'EXPLICIT_ROUTE', 'ROUTE_RECORD', 'HELLO', 'MESSAGE_ID',
            'MESSAGE_ID_ACK', 'MESSAGE_ID_LIST', 'DIAGNOSTIC', 'ROUTE', 'DIAG_RESPONSE', 'DIAG_SELECT',
            'RECOVERY_LABEL', 'UPSTREAM_LABEL', 'LABEL_SET', 'PROTECTION', 'PRIMARY_PATH_ROUTE',
            'DSBM_IP_ADDRESS', 'SBM_PRIORITY', 'DSBM_TIMER_INTERVALS', 'SBM_INFO', 'S2L_SUB_LSP', 'DETOUR',
            'CHALLENGE', 'DIFF_SERV', 'CLASSTYPE', 'LSP_REQUIRED_ATTRIBUTES', 'UPSTREAM_FLOWSPEC',
            'UPSTREAM_TSPEC', 'UPSTREAM_ADSPEC', 'NODE_CHAR', 'SUGGESTED_LABEL', 'ACCEPTABLE_LABEL_SET',
            'RESTART_CAP', 'SESSION_OF_INTEREST', 'LINK_CAPABILITY', 'Capability_Object', 'CONDITIONS',
            'RSVP_HOP_L2', 'LAN_NHOP_L2', 'LAN_NHOP_L3', 'LAN_LOOPBACK', 'TCLASS', 'SESSION_ASSOC',
            'LSP_TUNNEL_INTERFACE_ID', 'USER_ERROR_SPEC', 'NOTIFY_REQUEST', 'ADMIN_STATUS', 'LSP_ATTRIBUTES',
            'ALARM_SPEC', 'ASSOCIATION', 'SECONDARY_EXPLICIT_ROUTE', 'SECONDARY_RECORD_ROUTE',
            'CALL_ATTRIBUTES', 'REVERSE_LSP', 'S2L_SUB_LSP_FRAG', 'FAST_REROUTE', 'SESSION_ATTRIBUTE',
            'DCLASS', 'PACKETCABLE_EXTENSIONS', 'ATM_SERVICECLASS', 'CALL_OPS', 'GENERALIZED_UNI', 'CALL_ID',
            'ClassNum_3GPP2_Object', 'EXCLUDE_ROUTE', 'PCN',
        ),
    }
    FORMATLESS = {
        'rsvp-message': {
            'Reserved_0': 'IANA Message Types: Reserved',
            'Unassigned_11': 'IANA Message Types: Unassigned',
            'Reserved_14': 'IANA Message Types: Reserved',
        },
        'rsvp-object': {
            'NULL': 'RFC 2205 section 3.1.2: the receiver ignores the contents of a NULL object',
            'unassigned_2': 'IANA Class Names, Class Numbers, and Class Types: unassigned',
            'Unassigned_206': 'IANA Class Names, Class Numbers, and Class Types: Unassigned',
            'Unassigned_224': 'IANA Class Names, Class Numbers, and Class Types: Unassigned',
        },
    }
