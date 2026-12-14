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

#: The user data each registered PPID is probed with. NGAP's is a placeholder rather
#: than an aligned PER ``NGAP-PDU``, as its ``KNOWN_DEGRADED`` entry records.
_PPID_PAYLOAD = {
    47: _DTLS_RECORD,
    60: b'ngap-pdu',
    66: _DTLS_RECORD,
    67: _DTLS_RECORD,
    68: _DTLS_RECORD,
    69: _DTLS_RECORD,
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
    'sctp/PayloadProtocolIdentifier_3GPP_NG_Application_Protocol':
        ('pcapkit.protocols.application.ngap.protocol', 'NGAP'),
    'sctp/PayloadProtocolIdentifier_3GPP_NGAP_over_DTLS_over_SCTP':
        ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
    'sctp/PayloadProtocolIdentifier_3GPP_XnAP_over_DTLS_over_SCTP':
        ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
    'sctp/PayloadProtocolIdentifier_3GPP_F1AP_over_DTLS_over_SCTP':
        ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
    'sctp/PayloadProtocolIdentifier_3GPP_E1AP_over_DTLS_over_SCTP':
        ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
}
