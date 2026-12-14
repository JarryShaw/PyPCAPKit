# -*- coding: utf-8 -*-
"""data models for DDP protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

__all__ = ['DDP', 'ReadRequest', 'Terminate']


@info_final
class DDP(Protocol):
    """Data model for a DDP Segment Chunk and a DDP Stream Session Control message
    (:rfc:`5043#section-5.2`).

    A DDP Segment Chunk holds the fields of the DDP header (:rfc:`5041#section-4`),
    its RsvdULP field as octets or, where a
    :class:`~pcapkit.protocols.application.ddp.protocol.DDPContext` names RDMAP, the
    fields of the RDMAP Control Field and headers it carries (:rfc:`5040#section-4`);
    a DDP Stream Session Control message holds its Function Code
    (:rfc:`5043#section-5.2.3`).

    .. versionadded:: 1.12.0

    """

    #: DDP Source Sequence Number (DDP-SSN).
    ssn: 'int'

    if TYPE_CHECKING:
        #: Function Code, of a DDP Stream Session Control message.
        function: 'int'

        #: T, Tagged flag, of a DDP Segment Chunk.
        tagged: 'bool'
        #: L, Last flag, of a DDP Segment Chunk.
        last: 'bool'
        #: Rsvd, the four bits after the Last flag, of a DDP Segment Chunk.
        reserved: 'int'
        #: DV, Direct Data Placement Protocol Version, of a DDP Segment Chunk.
        version: 'int'
        #: RsvdULP, its octets, of a DDP Segment Chunk without RDMAP.
        rsvdulp: 'bytes'
        #: RV, RDMA Version, of a DDP Segment Chunk under RDMAP.
        rdmap_version: 'int'
        #: Rsv, the two bits after the RDMA Version, of a DDP Segment Chunk under
        #: RDMAP.
        rdmap_reserved: 'int'
        #: RDMA Message OpCode, of a DDP Segment Chunk under RDMAP.
        opcode: 'int'
        #: STag, Steering Tag, of a segment to a Tagged Buffer.
        stag: 'int'
        #: Invalidate STag, of a segment to an Untagged Buffer under RDMAP.
        invalidate: 'int'
        #: QN, Queue Number, of a segment to an Untagged Buffer.
        queue: 'int'
        #: MSN, Message Sequence Number, of a segment to an Untagged Buffer.
        msn: 'int'
        #: TO, Tagged Offset, of a segment to a Tagged Buffer, and MO, Message
        #: Offset, of one to an Untagged Buffer.
        offset: 'int'
        #: RDMA Read Request Header, of an RDMA Read Request under RDMAP.
        read_request: 'ReadRequest'
        #: Terminate Header, of a Terminate under RDMAP.
        terminate: 'Terminate'

        #: Private Data of a DDP Stream Session Control message, and ULP Payload of
        #: a DDP Segment Chunk.
        data: 'bytes'

        def __init__(self, ssn: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ReadRequest(Data):
    """Data model for an RDMA Read Request Header (:rfc:`5040#section-4.4`).

    .. versionadded:: 1.12.0

    """

    #: Data Sink STag (SinkSTag).
    sink_stag: 'int'
    #: Data Sink Tagged Offset (SinkTO).
    sink_offset: 'int'
    #: RDMA Read Message Size (RDMARDSZ).
    size: 'int'
    #: Data Source STag (SrcSTag).
    source_stag: 'int'
    #: Data Source Tagged Offset (SrcTO).
    source_offset: 'int'

    if TYPE_CHECKING:
        def __init__(self, sink_stag: 'int', sink_offset: 'int', size: 'int', source_stag: 'int', source_offset: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Terminate(Data):
    """Data model for a Terminate Header (:rfc:`5040#section-4.8`).

    .. versionadded:: 1.12.0

    """

    #: Layer.
    layer: 'int'
    #: EType, RDMA Error Type.
    etype: 'int'
    #: Error Code.
    code: 'int'
    #: M, DDP Segment Length valid.
    segment_length_valid: 'bool'
    #: D, DDP Header Included.
    ddp_header_included: 'bool'
    #: R, RDMAP Header Included.
    rdma_header_included: 'bool'
    #: Reserved, the last 13 bits.
    reserved: 'int'

    if TYPE_CHECKING:
        #: DDP Segment Length, where the DDP header is included.
        segment_length: 'int'
        #: Terminated DDP Header, its octets, where it is included.
        ddp_header: 'bytes'
        #: Terminated RDMA Header, its octets, where it is included.
        rdma_header: 'bytes'

        def __init__(self, layer: 'int', etype: 'int', code: 'int', segment_length_valid: 'bool', ddp_header_included: 'bool', rdma_header_included: 'bool', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
