# -*- coding: utf-8 -*-
"""constants for DDP protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Optional

__all__ = [
    'DDP_SSN_LENGTH', 'DDP_CONTROL_LENGTH', 'DDP_TAGGED_LENGTH', 'DDP_UNTAGGED_LENGTH', 'DDP_RSVDULP',
    'DDP_VERSION', 'DDP_FUNCTIONS', 'DDP_TERMINATE', 'DDP_PRIVATE_DATA', 'DDP_ULPS',
    'RDMAP_VERSIONS', 'RDMAP_OPCODES', 'RDMAP_TAGGED', 'RDMAP_QUEUES', 'RDMAP_INVALIDATE',
    'RDMAP_READ_REQUEST', 'RDMAP_TERMINATE', 'RDMAP_NO_PAYLOAD', 'RDMAP_READ_REQUEST_LENGTH',
    'RDMAP_TERMINATE_LENGTH', 'RDMAP_TERMINATE_ERRORS', 'RDMAP_TERMINATE_LLP', 'RDMAP_READ_REQUEST_FIELDS',
]

#: The octets of the DDP Source Sequence Number (DDP-SSN) every chunk opens with
#: (:rfc:`5043#section-5.2.1`).
DDP_SSN_LENGTH = 2

#: The octets of a DDP Stream Session Control message but its Private Data, its
#: DDP-SSN and Function Code (:rfc:`5043#section-5.2.3`).
DDP_CONTROL_LENGTH = 4

#: The octets of the DDP header of a segment to a Tagged Buffer
#: (:rfc:`5041#section-4.2`).
DDP_TAGGED_LENGTH = 14

#: The octets of the DDP header of a segment to an Untagged Buffer
#: (:rfc:`5041#section-4.3`).
DDP_UNTAGGED_LENGTH = 18

#: The octets of the RsvdULP field of the DDP header by its Tagged flag, one of a
#: segment to a Tagged Buffer and five of one to an Untagged Buffer
#: (:rfc:`5041#section-4.2`, :rfc:`5041#section-4.3`).
DDP_RSVDULP = {
    True: 1,
    False: 5,
}

#: The Direct Data Placement Protocol Version (DV) :rfc:`5041#section-4.1` defines;
#: another names another layout.
DDP_VERSION = 1

#: The Function Codes of a DDP Stream Session Control message, Initiate to Terminate
#: (:rfc:`5043#section-5.2.3`); the Private Data of another has no format.
DDP_FUNCTIONS = range(0x001, 0x005)

#: The Function Code of a DDP Stream Session Terminate, which carries no Private
#: Data (:rfc:`5043#section-5.2.3`).
DDP_TERMINATE = 0x004

#: The most octets of Private Data a DDP Stream Session Control message carries
#: (:rfc:`5043#section-5.2.3`).
DDP_PRIVATE_DATA = 512

#: The Upper Layer Protocols a
#: :class:`~pcapkit.protocols.application.ddp.protocol.DDPContext` names, whose
#: fields :class:`~pcapkit.protocols.application.ddp.protocol.DDP` reads from the
#: RsvdULP field and the ULP Payload: RDMAP (:rfc:`5040`).
DDP_ULPS = ('RDMAP',)

#: The RDMA Versions (RV) :rfc:`5040#section-4.1` defines, of the RDMA Consortium and
#: of :rfc:`5040`; another names another layout.
RDMAP_VERSIONS = (0, 1)

#: The RDMA Message OpCodes :rfc:`5040#section-4.1` defines, RDMA Write to
#: Terminate; another has no format.
RDMAP_OPCODES = range(0, 8)

#: The OpCodes whose messages go to a Tagged Buffer, RDMA Write and RDMA Read
#: Response (:rfc:`5040#section-4.1`).
RDMAP_TAGGED = (0, 2)

#: The Queue Number each OpCode to an Untagged Buffer takes, by OpCode
#: (:rfc:`5040#section-4.1`).
RDMAP_QUEUES = {
    1: 1,
    3: 0,
    4: 0,
    5: 0,
    6: 0,
    7: 2,
}

#: The OpCodes whose Invalidate STag is valid, Send with Invalidate and Send with SE
#: and Invalidate (:rfc:`5040#section-4.1`); that of another is zero.
RDMAP_INVALIDATE = (4, 6)

#: The OpCode of an RDMA Read Request (:rfc:`5040#section-4.1`).
RDMAP_READ_REQUEST = 1

#: The OpCode of a Terminate (:rfc:`5040#section-4.1`).
RDMAP_TERMINATE = 7

#: The OpCodes whose messages carry no ULP Message, RDMA Read Request and Terminate
#: (:rfc:`5040#section-4.2`).
RDMAP_NO_PAYLOAD = (1, 7)

#: The octets of an RDMA Read Request Header, and of a Terminated RDMA Header
#: (:rfc:`5040#section-4.4`, :rfc:`5040#section-4.8`).
RDMAP_READ_REQUEST_LENGTH = 28

#: The octets of a Terminate Header's Terminate Control and Reserved
#: (:rfc:`5040#section-4.8`).
RDMAP_TERMINATE_LENGTH = 4

#: The Error Codes a Terminate Control takes by its Layer and EType, those of
#: Figure 9 of :rfc:`5040#section-4.8` for RDMAP and of :rfc:`5041#section-7.2` for
#: DDP, :obj:`None` for any: an RDMAP Local Catastrophic Error has no Error Code,
#: and a DDP Error Type of 0x3 is reserved for the LLP. Another Layer and EType are
#: not valid, but those of :data:`RDMAP_TERMINATE_LLP`.
RDMAP_TERMINATE_ERRORS = {
    (0x0, 0x0): None,
    (0x0, 0x1): (0x00, 0x01, 0x02, 0x03, 0x04, 0x09, 0xFF),
    (0x0, 0x2): (0x05, 0x06, 0x07, 0x08, 0x09, 0xFF),
    (0x1, 0x0): (0x00,),
    (0x1, 0x1): (0x00, 0x01, 0x02, 0x03, 0x04),
    (0x1, 0x2): (0x01, 0x02, 0x03, 0x04, 0x05, 0x06),
    (0x1, 0x3): None,
}  # type: dict[tuple[int, int], Optional[tuple[int, ...]]]

#: The Layer of a Terminate Control the LLP reports, whose EType and Error Code
#: Figure 9 of :rfc:`5040#section-4.8` leaves to the LLP's specification; that of
#: SCTP, :rfc:`5043`, defines none, so any is taken.
RDMAP_TERMINATE_LLP = 0x2

#: The fields of an RDMA Read Request Header, in order, each with its bits
#: (:rfc:`5040#section-4.4`).
RDMAP_READ_REQUEST_FIELDS = (
    ('sink_stag', 32), ('sink_offset', 64), ('size', 32), ('source_stag', 32), ('source_offset', 64),
)
