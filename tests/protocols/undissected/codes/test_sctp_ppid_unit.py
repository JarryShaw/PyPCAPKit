# -*- coding: utf-8 -*-
"""The SCTP payload protocol identifiers no dissector is bound to (#3008).

:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
binds a PPID to the protocol of a DATA chunk's payload, and the payload of every
other PPID reaches :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'

#: What each pinned PPID carries, in the DATA chunk of the probe.
PAYLOAD = b'probe'


class SCTPPayloadProtocolCodesTests(_ledger.CodesLedger):
    """SCTP payload protocol identifiers."""

    FAMILY_MODULE = None

    UNDISSECTED = {
        'sctp-ppid': (
            'IUA',
            'M2UA',
            'M3UA',
            'SUA',
            'M2PA',
            'V5UA',
            'H_248',
            'BICC_Q_2150_3',
            'DUA',
            'H_323',
            'Q_IPC_Q_2150_3',
            'SBc_AP',
            'LCS_AP',
            'Diameter_in_a_SCTP_DATA_chunk',
            'WebRTC_DCEP',
            'WebRTC_String',
            'WebRTC_Binary_Partial',
            'WebRTC_Binary',
            'WebRTC_String_Partial',
            'PayloadProtocolIdentifier_3GPP_PUA',
            'WebRTC_String_Empty',
            'WebRTC_Binary_Empty',
            'PayloadProtocolIdentifier_3GPP_Xw_Control_Plane',
            'PayloadProtocolIdentifier_3GPP_W1AP',
            'DTLS_Chunk_Key_Management_Messages',
        ),
    }
    FORMATLESS = {
        'sctp-ppid': {
            'Reserved_by_SCTP': 'IANA SCTP Payload Protocol Identifiers: Reserved by SCTP',
            'Unassigned_26': 'IANA SCTP Payload Protocol Identifiers: Unassigned',
        },
    }
    WONTFIX = {
        'sctp-ppid': {
            'IRCP_Inter_Router_Capability_Protocol': '#3045: no published format: the registration names no document',
            'MPICH2': '#3045: no published format: the registration names no document',
            'Fractal_Generator_Protocol': '#3045: no published format: the registration names no document',
            'Ping_Pong_Protocol': '#3045: no published format: the registration names no document',
            'CalcApp_Protocol': '#3045: no published format: the registration names no document',
            'Scripting_Service_Protocol': '#3045: no published format: the registration names no document',
            'NetPerfMeter_Protocol_Control_Channel': '#3045: no published format: the registration names no document',
            'NetPerfMeter_Protocol_Data_Channel': '#3045: no published format: the registration names no document',
            'Echo': '#3046: no payload format: the service carries arbitrary octets',
            'Discard': '#3046: no payload format: the service carries arbitrary octets',
            'Daytime': '#3046: no payload format: the service carries arbitrary octets',
            'Character_Generator': '#3046: no payload format: the service carries arbitrary octets',
            'SSH_over_SCTP': '#3045: no published format: the registration names no document',
            'R14P_BER_Encoded_ASN_1_over_SCTP': '#3045: no published format: the registration names no document',
            'Generic_Data_Transfer_Protocol': '#3045: no published format: the registration names no document',
            'ELE2_Lawful_Interception': '#3045: no published format: the registration names no document',
        },
    }

    def families(self) -> 'dict[str, Any]':
        """The one family, which no module of the option-family generator owns."""
        return {'sctp-ppid': None}

    def registry(self, label: 'str') -> 'Any':
        """The protocols bound to a PPID."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        return SCTP.__proto__

    def round_trip(self, label: 'str', name: 'str', code: 'Any') -> 'str':
        """A DATA chunk of ``code`` carries its payload as Raw, and rebuilds byte for byte."""
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        octets = SCTP.from_fields(srcport=50000, dstport=80, vtag=0x11223344, chksum=b'\x00' * 4,
                                  chunks=[(Chunk.Payload_Data, {'ppid': code, 'data': PAYLOAD})]).data
        packet = SCTP(octets, len(octets))
        if _ledger.class_path(packet.payload) != _ledger.RAW or packet.payload.data != PAYLOAD:
            return f'the payload reaches {_ledger.class_path(packet.payload)}'
        again = SCTP.from_data(packet.info).data
        return '' if again == octets else f'{octets.hex()} != {again.hex()}'
