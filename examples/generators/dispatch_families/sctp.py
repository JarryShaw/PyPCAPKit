# -*- coding: utf-8 -*-
"""The ``sctp`` family: ``SCTP.__proto__``, keyed by payload protocol identifier (#496).

A family module of :file:`examples/generators/dispatch.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/dispatch.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any

#: The DTLS record the ``udp`` family probes port 5684 with: ``application_data``,
#: legacy version 0xFEFD, epoch 0, sequence number 1, zero-length fragment.
_DTLS_RECORD = b'\x17\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00'

#: A ForCES Heartbeat from CE 1 to FE 2: version 1, 24 octets, no TLV.
_FORCES_HEARTBEAT = b'\x10\x0f\x00\x06\x40\x00\x00\x01\x00\x00\x00\x02' + bytes(12)

#: The user data each registered PPID is probed with. The AP family's are placeholders
#: rather than aligned PER PDUs, as their ``KNOWN_DEGRADED`` entries record.
_PPID_PAYLOAD = {
    # TALI ``test``, of no data payload.
    9: b'TALItest\x00\x00',
    # ASAP_ENDPOINT_KEEP_ALIVE_ACK, and ENRP_LIST_REQUEST from server 1 to 0.
    11: b'\x08\x00\x00\x04',
    12: b'\x05\x00\x00\x0c\x00\x00\x00\x01\x00\x00\x00\x00',
    # A SIMCO session establishment request, of its protocol version attribute.
    15: b'\x01\x01\x00\x08\x00\x00\x00\x01\x00\x01\x00\x04\x03\x00\x00\x00',
    # An RDMA Write, last, to STag 0x1234, and a DDP Stream Session Initiate.
    16: b'\x00\x07\xc1\x40\x00\x00\x12\x34' + bytes(8) + b'payload',
    17: b'\x00\x01\x00\x01',
    # A ForCES Heartbeat on each channel.
    21: _FORCES_HEARTBEAT,
    22: _FORCES_HEARTBEAT,
    23: _FORCES_HEARTBEAT,
    47: _DTLS_RECORD,
    63: b'GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n',
    66: _DTLS_RECORD,
    67: _DTLS_RECORD,
    68: _DTLS_RECORD,
    69: _DTLS_RECORD,
    # A placeholder for each PPID of the AP family, not an aligned PER PDU of its member.
    18: b's1ap-pdu',
    19: b'rua-pdu',
    20: b'hnbap-pdu',
    25: b'nbap-pdu',
    27: b'x2ap-pdu',
    31: b'sabp-pdu',
    42: b'rna-pdu',
    43: b'm2ap-pdu',
    44: b'm3ap-pdu',
    58: b'xwap-pdu',
    60: b'ngap-pdu',
    61: b'xnap-pdu',
    62: b'f1ap-pdu',
    64: b'e1ap-pdu',
    70: b'e2ap-pdu',
    71: b'e2ap-pdu',
    72: b'e2ap-pdu',
}


def _registry() -> 'Any':
    from pcapkit.protocols.transport.sctp.protocol import SCTP
    return SCTP.__proto__


def _build(ppid: 'Any') -> 'Any':
    from pcapkit.const.sctp.chunk import Chunk
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    payload = _PPID_PAYLOAD.get(int(ppid))
    if payload is None:
        raise LookupError(f'sctp: no payload builder for PPID {ppid!r}')
    sctp = bytes(SCTP.from_fields(srcport=50000, dstport=80, vtag=0x11223344, chksum=b'\x00' * 4,
                                  chunks=[(Chunk.Payload_Data, {'ppid': ppid, 'data': payload})]))
    frame = generator._ethernet(0x0800, generator._ip4(132, sctp))
    return generator._extract_first(generator._pcap_bytes((frame,), linktype=1), '.pcap')


#: The families this module adds.
FAMILIES = (
    generator.Family('sctp', _registry, _build),
)

#: The class each case of :data:`FAMILIES` is pinned to, as
#: :data:`examples.generators.dispatch.PINNED_TARGETS` describes.
PINNED_TARGETS = {
    'sctp/Diameter_in_a_DTLS_SCTP_DATA_chunk':
        ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
    'sctp/S1_Application_Protocol':
        ('pcapkit.protocols.application.s1ap.protocol', 'S1AP'),
    'sctp/RUA':
        ('pcapkit.protocols.application.rua.protocol', 'RUA'),
    'sctp/HNBAP':
        ('pcapkit.protocols.application.hnbap.protocol', 'HNBAP'),
    'sctp/NBAP':
        ('pcapkit.protocols.application.nbap.protocol', 'NBAP'),
    'sctp/X2AP':
        ('pcapkit.protocols.application.x2ap.protocol', 'X2AP'),
    'sctp/Service_Area_Broadcast_Protocol':
        ('pcapkit.protocols.application.sabp.protocol', 'SABP'),
    'sctp/PayloadProtocolIdentifier_3GPP_RNA':
        ('pcapkit.protocols.application.rna.protocol', 'RNA'),
    'sctp/PayloadProtocolIdentifier_3GPP_M2AP':
        ('pcapkit.protocols.application.m2ap.protocol', 'M2AP'),
    'sctp/PayloadProtocolIdentifier_3GPP_M3AP':
        ('pcapkit.protocols.application.m3ap.protocol', 'M3AP'),
    'sctp/PayloadProtocolIdentifier_3GPP_XwAP':
        ('pcapkit.protocols.application.xwap.protocol', 'XwAP'),
    'sctp/PayloadProtocolIdentifier_3GPP_NG_Application_Protocol':
        ('pcapkit.protocols.application.ngap.protocol', 'NGAP'),
    'sctp/PayloadProtocolIdentifier_3GPP_Xn_Application_Protocol':
        ('pcapkit.protocols.application.xnap.protocol', 'XnAP'),
    'sctp/PayloadProtocolIdentifier_3GPP_F1_Application_Protocol':
        ('pcapkit.protocols.application.f1ap.protocol', 'F1AP'),
    'sctp/PayloadProtocolIdentifier_3GPP_E1_Application_Protocol':
        ('pcapkit.protocols.application.e1ap.protocol', 'E1AP'),
    'sctp/E2_CP':
        ('pcapkit.protocols.application.e2ap.protocol', 'E2AP'),
    'sctp/O_RAN_D2':
        ('pcapkit.protocols.application.e2ap.protocol', 'E2AP'),
    'sctp/E2_DU':
        ('pcapkit.protocols.application.e2ap.protocol', 'E2AP'),
    'sctp/PayloadProtocolIdentifier_3GPP_NGAP_over_DTLS_over_SCTP':
        ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
    'sctp/PayloadProtocolIdentifier_3GPP_XnAP_over_DTLS_over_SCTP':
        ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
    'sctp/PayloadProtocolIdentifier_3GPP_F1AP_over_DTLS_over_SCTP':
        ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
    'sctp/PayloadProtocolIdentifier_3GPP_E1AP_over_DTLS_over_SCTP':
        ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
    'sctp/TALI': ('pcapkit.protocols.application.tali.protocol', 'TALI'),
    'sctp/ASAP': ('pcapkit.protocols.application.asap.protocol', 'ASAP'),
    'sctp/ENRP': ('pcapkit.protocols.application.enrp.protocol', 'ENRP'),
    'sctp/SIMCO_draft_kiesel_midcom_simco_sctp_00_txt':
        ('pcapkit.protocols.application.simco.protocol', 'SIMCO'),
    'sctp/DDP_Segment_Chunk': ('pcapkit.protocols.application.ddp.protocol', 'DDP'),
    'sctp/DDP_Stream_Session_Control': ('pcapkit.protocols.application.ddp.protocol', 'DDP'),
    'sctp/ForCES_HP': ('pcapkit.protocols.application.forces.protocol', 'ForCES'),
    'sctp/ForCES_MP': ('pcapkit.protocols.application.forces.protocol', 'ForCES'),
    'sctp/ForCES_LP': ('pcapkit.protocols.application.forces.protocol', 'ForCES'),
    # The version-identifying proxy, as for ``tcp/80``.
    'sctp/HTTP_SCTP': ('pcapkit.protocols.application.http.protocol', 'HTTP'),
}
