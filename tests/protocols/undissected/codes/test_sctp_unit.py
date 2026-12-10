# -*- coding: utf-8 -*-
"""The SCTP chunks, parameters and error causes with no per-entry handler (#3008).

The ``sctp-chunk``, ``sctp-parameter`` and ``sctp-cause`` families of
:file:`examples/generators/option_families/sctp.py`. Each code reaches the generic
reader: ``_read_chunk_donone``, ``_read_param_donone`` or ``_read_cause_donone`` of
:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class SCTPCodesTests(_ledger.CodesLedger):
    """SCTP chunk types, parameter types and error cause codes."""

    FAMILY_MODULE = 'sctp'

    UNDISSECTED = {
        'sctp-chunk': (
            'Reserved_for_Explicit_Congestion_Notification_Echo',
            'Reserved_for_Congestion_Window_Reduced',
            'Authentication_Chunk',
            'DTLS',
            'Address_Configuration_Acknowledgment',
            'Re_configuration_Chunk',
            'Address_Configuration_Change_Chunk',
        ),
        'sctp-parameter': (
            'Outgoing_SSN_Reset_Request_Parameter',
            'Incoming_SSN_Reset_Request_Parameter',
            'SSN_TSN_Reset_Request_Parameter',
            'Re_configuration_Response_Parameter',
            'Add_Outgoing_Streams_Request_Parameter',
            'Add_Incoming_Streams_Request_Parameter',
            'Reserved_for_ECN_Capable',
            'Zero_Checksum_Acceptable',
            'Random',
            'Chunk_List',
            'Requested_HMAC_Algorithm_Parameter',
            'DTLS_Key_Management',
            'Add_IP_Address',
            'Delete_IP_Address',
            'Error_Cause_Indication',
            'Set_Primary_Address',
            'Success_Indication',
            'Adaptation_Layer_Indication',
        ),
        'sctp-cause': (
            'Missing_DTLS_Chunk_Support',
            'No_Common_DTLS_Key_Management_Method',
            'DTLS_Key_Management_Tie_Breaker_Collision',
            'Incompatible_DTLS_Key_Management_Roles',
            'Request_to_Delete_Last_Remaining_IP_Address',
            'Operation_Refused_Due_to_Resource_Shortage',
            'Request_to_Delete_Source_IP_Address',
            'Association_Aborted_due_to_illegal_ASCONF_ACK',
            'Request_refused_no_authorization',
            'Unsupported_HMAC_Identifier',
        ),
    }
    FORMATLESS = {
        'sctp-chunk': {
            'Reserved_for_IETF_defined_Chunk_Extensions_63':
                'IANA SCTP Chunk Types: Reserved for IETF-defined Chunk Extensions',
            'Reserved_for_IETF_defined_Chunk_Extensions_127':
                'IANA SCTP Chunk Types: Reserved for IETF-defined Chunk Extensions',
            'Unassigned_129': 'IANA SCTP Chunk Types: Unassigned',
            'Unassigned_131': 'IANA SCTP Chunk Types: Unassigned',
            'Reserved_for_IETF_defined_Chunk_Extensions_191':
                'IANA SCTP Chunk Types: Reserved for IETF-defined Chunk Extensions',
            'Reserved_for_IETF_defined_Chunk_Extensions_255':
                'IANA SCTP Chunk Types: Reserved for IETF-defined Chunk Extensions',
        },
        'sctp-parameter': {
            'Unassigned_10': 'IANA SCTP Chunk Parameter Types: Unassigned',
            'Unassigned_32775': 'IANA SCTP Chunk Parameter Types: Unassigned',
            'Reserved_for_IETF_defined_Chunk_Extensions':
                'IANA SCTP Chunk Parameter Types: Reserved for IETF-defined Chunk Extensions',
        },
    }
