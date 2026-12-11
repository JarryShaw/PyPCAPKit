# -*- coding: utf-8 -*-
"""data models for SCTP flow tracing

.. versionadded:: 1.11.0

"""

from typing import TYPE_CHECKING, Generic, Optional, TypeVar

from pcapkit.corekit.infoclass import Info, info_final
from pcapkit.corekit.packet import DeferredPacket
from pcapkit.foundation.traceflow.data import Deferred
from pcapkit.utilities.compat import Tuple

__all__ = ['End', 'Direction', 'BufferID', 'Packet', 'Buffer', 'Index']

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Any

    from dictdumper.dumper import Dumper
    from typing_extensions import TypeAlias

    from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
    from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
    from pcapkit.foundation.reassembly.sctp.data import Datagram as SCTP_Datagram
    from pcapkit.foundation.reassembly.sctp.data import Packet as SCTP_Packet
    from pcapkit.foundation.reassembly.sctp.reassembly import SCTP as SCTP_Reassembly
    from pcapkit.foundation.traceflow.data import FrameRecord
    from pcapkit.protocols.misc.pcap.frame.data import Frame as Data_Frame

_AT = TypeVar('_AT', 'IPv4Address', 'IPv6Address')

#: An endpoint of an association, i.e. ``(port, tag, peer port)``.
#:
#: Its SCTP port, its own Verification Tag, which is the Initiate Tag it sent,
#: and its peer's port. Every packet sent to it carries that tag
#: (:rfc:`9260#section-8.5`), whatever address it is sent to
#: (:rfc:`9260#section-6.4`).
End: 'TypeAlias' = Tuple[int, int, int]

#: One direction of an association, i.e. ``(end, inbound)``.
#:
#: The packets sent to ``end`` if ``inbound``, else the packets it sends.
Direction: 'TypeAlias' = Tuple[End, bool]

#: Buffer ID, i.e. ``(port, tag, port, tag)``.
#:
#: The source port and Verification Tag of the packet that opened the flow, then
#: its destination's, a tag the packet did not carry :data:`None`. A plain
#: :obj:`tuple`, as :data:`TCP's <pcapkit.foundation.traceflow.tcp.data.BufferID>`
#: is, for the same reason.
BufferID: 'TypeAlias' = Tuple[int, Optional[int], int, Optional[int]]


@info_final
class Packet(Info, Generic[_AT]):
    """Data structure for a packet submitted to **SCTP flow tracing**.

    See Also:
        * :meth:`pcapkit.foundation.traceflow.traceflow.TraceFlow.dump`
        * :term:`trace.sctp.packet`

    """

    #: Data link type -- the PCAP global header's, or that of the PCAP-NG
    #: interface the packet was captured on.
    protocol: 'Enum_LinkType'
    #: Frame number.
    index: 'int'
    #: Extracted frame info -- the default engine's frame, a third-party
    #: engine's :class:`~pcapkit.foundation.traceflow.data.FrameRecord`, or
    #: the :obj:`dict` PyShark's adapter reports, which carries no frame record.
    frame: 'Data_Frame | FrameRecord | dict[str, Any]'
    #: Source IP, of the IP layer carrying the SCTP packet.
    src: '_AT'
    #: Destination IP, of the IP layer carrying the SCTP packet.
    dst: '_AT'
    #: SCTP source port.
    srcport: 'int'
    #: SCTP destination port.
    dstport: 'int'
    #: Verification Tag.
    vtag: 'int'
    #: Frame timestamp.
    timestamp: 'float'
    #: Type of each chunk the packet bundles, in order, up to one whose type stops
    #: the processing of the packet (:rfc:`9260#section-3.2`).
    chunks: 'tuple[Enum_Chunk, ...]'
    #: Initiate Tag of the first INIT or INIT ACK chunk of :attr:`chunks`, or
    #: :data:`None` if there is none, or its Length ends inside its fixed fields.
    init_tag: 'Optional[int]'
    #: Whether an ABORT or SHUTDOWN COMPLETE chunk of :attr:`chunks` has its T bit
    #: set, so that :attr:`vtag` is the sender's own tag, reflected
    #: (:rfc:`9260#section-3.3.7`, :rfc:`9260#section-3.3.13`).
    reflected: 'bool'
    #: Each DATA or I-DATA chunk of :attr:`chunks`, as SCTP reassembly takes it
    #: (:term:`reasm.sctp.packet`), whole messages included.
    user_data: 'tuple[SCTP_Packet, ...]'

    if TYPE_CHECKING:
        def __init__(self, protocol: 'Enum_LinkType', index: 'int', frame: 'Data_Frame | FrameRecord | dict[str, Any]', src: '_AT', dst: '_AT', srcport: 'int', dstport: 'int', vtag: 'int', timestamp: 'float', chunks: 'tuple[Enum_Chunk, ...]', init_tag: 'Optional[int]', reflected: 'bool', user_data: 'tuple[SCTP_Packet, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class Buffer(Info):
    """Data structure for an **SCTP flow tracing** buffer.

    See Also:
        * :attr:`pcapkit.foundation.traceflow.traceflow.TraceFlow.index`
        * :term:`trace.sctp.buffer`

    """

    #: Output dumper object.
    fpout: 'Dumper'
    #: List of frame index, **both directions**, in capture order. This is the
    #: authoritative ordering; :attr:`forward` and :attr:`reverse` are
    #: subsequences of it.
    index: 'list[int]'
    #: Flow label, built from the packet that opened the flow, cf.
    #: :meth:`TraceFlow._make_label
    #: <pcapkit.foundation.traceflow.traceflow.TraceFlow._make_label>`.
    label: 'str'
    #: List of frame index sent in the direction of the packet that opened the
    #: flow, in capture order.
    forward: 'list[int]'
    #: List of frame index sent the other way, in capture order. Always empty
    #: when tracing unidirectionally.
    reverse: 'list[int]'
    #: Each direction the flow is found by, to whether its packets go
    #: :attr:`forward`, as its tracer has learnt them.
    directions: 'dict[Direction, bool]'
    #: The flow's own :class:`~pcapkit.foundation.reassembly.sctp.reassembly.SCTP`
    #: reassembler, fed each DATA and I-DATA chunk as it is traced, or :data:`None`
    #: when the tracer was not asked to analyse the application layer.
    reassembly: 'Optional[SCTP_Reassembly]'

    if TYPE_CHECKING:
        def __init__(self, fpout: 'Dumper', index: 'list[int]', label: 'str', forward: 'list[int]', reverse: 'list[int]', directions: 'dict[Direction, bool]', reassembly: 'Optional[SCTP_Reassembly]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class Index(DeferredPacket, Info):
    """Data structure for a traced **SCTP flow**, as an index entry.

    See Also:
        * element from :attr:`pcapkit.foundation.traceflow.traceflow.TraceFlow.index`
          *tuple*
        * :term:`trace.sctp.index`

    """

    #: Listing ``packet`` here is what makes :attr:`packet` lazy -- see
    #: :class:`~pcapkit.corekit.packet.DeferredPacket`.
    __additional__ = ['packet']
    #: Placeholder class :attr:`packet` may hold, for
    #: :class:`~pcapkit.corekit.packet.DeferredPacket` to resolve.
    __deferred__ = Deferred

    #: Path of the flow's output file, or :data:`None` when the output format
    #: writes no file. Open and finalised flows report the same path.
    fpout: 'Optional[str]'
    #: Tuple of frame index, **both directions**, in capture order.
    index: 'tuple[int, ...]'
    #: Flow label, built from the packet that opened the flow.
    label: 'str'
    #: Frame index of the packets travelling in the direction that opened the
    #: flow, in capture order.
    forward: 'tuple[int, ...]'
    #: Frame index of the packets travelling the other way, in capture order.
    #: Empty when tracing unidirectionally.
    reverse: 'tuple[int, ...]'
    #: The association's reassembled **user messages**, or :data:`None` when the
    #: tracer was not asked for them (``analyze=False``, the default). Reassembled
    #: on the first read, and each message's own
    #: :attr:`~pcapkit.foundation.reassembly.sctp.data.Datagram.packet` is parsed
    #: later still.
    packet: 'Optional[tuple[SCTP_Datagram, ...]]'

    if TYPE_CHECKING:
        def __init__(self, fpout: 'Optional[str]', index: 'tuple[int, ...]', label: 'str', forward: 'tuple[int, ...]', reverse: 'tuple[int, ...]', packet: 'Optional[tuple[SCTP_Datagram, ...] | Deferred]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long
