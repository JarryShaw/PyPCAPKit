# -*- coding: utf-8 -*-
"""data models for TCP flow tracing

.. versionremoved:: 1.7.0

   ``pcapkit.foundation.traceflow.data.tcp``, with no alias: the module moved here
   (:issue:`2882`).

"""

from typing import TYPE_CHECKING, Generic, TypeVar

from pcapkit.corekit.infoclass import Info, info_final
from pcapkit.corekit.packet import DeferredPacket
from pcapkit.foundation.traceflow.data import Deferred
from pcapkit.utilities.compat import Tuple

__all__ = ['BufferID', 'Packet', 'Buffer', 'Index']

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Any, Optional

    from dictdumper.dumper import Dumper
    from typing_extensions import TypeAlias

    from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
    from pcapkit.foundation.reassembly.tcp.data import Datagram as TCP_Datagram
    from pcapkit.foundation.reassembly.tcp.reassembly import TCP as TCP_Reassembly
    from pcapkit.foundation.traceflow.data import FrameRecord
    from pcapkit.protocols.misc.pcap.frame.data import Frame as Data_Frame

_AT = TypeVar('_AT', 'IPv4Address', 'IPv6Address')

#: Buffer ID, i.e. ``(address, port, address, port)``.
#:
#: A plain :obj:`tuple` rather than an :class:`~pcapkit.corekit.infoclass.Info`
#: **deliberately**: :class:`~pcapkit.corekit.infoclass.Info` inherits
#: :class:`collections.abc.Mapping`, which sets ``__hash__ = None``, so an
#: :class:`~pcapkit.corekit.infoclass.Info` cannot be a :obj:`dict` key at all.
#:
#: When tracing bidirectionally -- the default -- the two endpoints are ordered
#: canonically rather than as (source, destination), so that both halves of one
#: conversation produce the same key; see :meth:`TraceFlow.make_bufid
#: <pcapkit.foundation.traceflow.traceflow.TraceFlow.make_bufid>`. The shape is
#: unchanged either way.
BufferID: 'TypeAlias' = Tuple[_AT, int, _AT, int]


@info_final
class Packet(Info, Generic[_AT]):
    """Data structure for a packet submitted to **TCP flow tracing**.

    See Also:
        * :meth:`pcapkit.foundation.traceflow.traceflow.TraceFlow.dump`
        * :term:`trace.tcp.packet`

    .. versionchanged:: 1.6.0

       A third-party engine's :attr:`frame` is a
       :class:`~pcapkit.foundation.traceflow.data.FrameRecord`, which
       :meth:`to_dict` exports as an
       :class:`~pcapkit.corekit.multidict.OrderedMultiDict`; so
       ``Packet.from_dict(packet.to_dict())`` holds the frame as an
       :class:`~pcapkit.corekit.infoclass.OrderedMultiInfo`, not a
       :class:`~pcapkit.foundation.traceflow.data.FrameRecord`
       (:issue:`2726`).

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
    #: TCP synchronise (SYN) flag.
    syn: 'bool'
    #: TCP finish (FIN) flag.
    fin: 'bool'
    #: TCP reset (RST) flag. A connection can end abruptly as well as politely
    #: (:rfc:`9293#section-3.5.3`), and the tracer cannot notice that unless the
    #: flag reaches it, otherwise a reset connection looks merely idle and a later
    #: connection reusing the same endpoints merges into it.
    rst: 'bool'
    #: Source IP.
    src: '_AT'
    #: Destination IP.
    dst: '_AT'
    #: TCP source port.
    srcport: 'int'
    #: TCP destination port.
    dstport: 'int'
    #: Frame timestamp.
    timestamp: 'float'
    #: TCP sequence number. Carried so that a tracer asked to analyse the
    #: application layer can hand the segment to
    #: :class:`~pcapkit.foundation.reassembly.tcp.reassembly.TCP` rather than reassemble the
    #: stream itself -- a tracer that simply concatenated payloads in capture order
    #: would be silently wrong on the first retransmission or reordering.
    seq: 'int'
    #: TCP acknowledgement number, which is what the reassembler keys a payload
    #: buffer on.
    ack: 'int'
    #: Raw :obj:`bytes` type TCP header. The tracer reads the ACK flag from its
    #: flags octet (:rfc:`9293#section-3.1`). With a header too short to hold
    #: one, as PyShark's empty one, only a recorded teardown tells a new
    #: connection's SYN.
    header: 'bytes'
    #: Raw :obj:`bytearray` type TCP payload, i.e. the application-layer octets
    #: this segment carries.
    payload: 'bytearray'

    if TYPE_CHECKING:
        def __init__(self, protocol: 'Enum_LinkType', index: 'int', frame: 'Data_Frame | FrameRecord | dict[str, Any]', syn: 'bool', fin: 'bool', rst: 'bool', src: '_AT', dst: '_AT', srcport: 'int', dstport: 'int', timestamp: 'float', seq: 'int', ack: 'int', header: 'bytes', payload: 'bytearray') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class Buffer(Info, Generic[_AT]):
    """Data structure for a **TCP flow tracing** buffer.

    See Also:
        * :attr:`pcapkit.foundation.traceflow.traceflow.TraceFlow.index`
        * :term:`trace.tcp.buffer`

    .. versionchanged:: 1.10.0

       Holds :attr:`base_seq`, which tells a new connection's SYN from a
       retransmission (:issue:`2962`).

    """

    #: Output dumper object.
    fpout: 'Dumper'
    #: List of frame index, **both directions**, in capture order. This is the
    #: authoritative ordering; :attr:`forward` and :attr:`reverse` are
    #: subsequences of it.
    index: 'list[int]'
    #: Flow label, built from the packet that opened the flow, cf.
    #: :meth:`TCP.trace <pcapkit.foundation.traceflow.tcp.traceflow.TCP.trace>`.
    label: 'str'
    #: ``(address, port)`` of the endpoint whose packet opened this flow. It
    #: defines what "forward" means for the flow, and it is the endpoint the
    #: :attr:`label` names first.
    origin: 'tuple[_AT, int]'
    #: List of frame index sent **by** :attr:`origin`, in capture order.
    forward: 'list[int]'
    #: List of frame index sent **to** :attr:`origin`, in capture order. Always
    #: empty when tracing unidirectionally, since the reverse half of the
    #: conversation is then a flow of its own.
    reverse: 'list[int]'
    #: Endpoints observed to have sent a TCP **FIN**. A bidirectional flow is a
    #: whole connection, and a connection closes only once *both* halves have
    #: finished (:rfc:`9293#section-3.6`), so the set has to be tracked rather
    #: than a single flag: submitting on the first FIN would cut the peer's FIN
    #: and the final acknowledgement out of the flow. Where the header holds the
    #: flags, a FIN counts only with ACK set, as a receiver reads one
    #: (:rfc:`9293#section-3.10.7.4`).
    fin: 'set[tuple[_AT, int]]'
    #: Whether a TCP **RST** has been seen on this flow. A reset ends the
    #: connection at once (:rfc:`9293#section-3.5.3`), where a polite close needs
    #: a FIN from each side, so it is tracked as a flag rather than per endpoint.
    reset: 'bool'
    #: Base sequence number of each direction, keyed by its sender, as
    #: Wireshark's TCP dissector sets it: the sequence number of the first
    #: segment it sends if a SYN, and one less if not, or, if the peer sent a
    #: segment with ACK set before that, the segment's acknowledgement number
    #: less one. A SYN whose sequence number differs from its direction's opens
    #: a new flow. Empty where :attr:`Packet.header
    #: <pcapkit.foundation.traceflow.tcp.data.Packet.header>` holds no flags, as
    #: PyShark's holds none.
    base_seq: 'dict[tuple[_AT, int], int]'
    #: The flow's own :class:`~pcapkit.foundation.reassembly.tcp.reassembly.TCP` reassembler,
    #: fed each segment as it is traced, or :data:`None` when the tracer was not
    #: asked to analyse the application layer. One per flow rather than one per
    #: tracer, so that
    #: :attr:`Index.packet <pcapkit.foundation.traceflow.tcp.data.Index.packet>` can
    #: flush *this* conversation without disturbing any other.
    reassembly: 'Optional[TCP_Reassembly]'

    if TYPE_CHECKING:
        # NOTE: one line, however long: ``# pylint: disable`` is line-scoped and
        # ``unused-argument`` is reported against the ``def``.
        def __init__(self, fpout: 'Dumper', index: 'list[int]', label: 'str', origin: 'tuple[_AT, int]', forward: 'list[int]', reverse: 'list[int]', fin: 'set[tuple[_AT, int]]', reset: 'bool', base_seq: 'dict[tuple[_AT, int], int]', reassembly: 'Optional[TCP_Reassembly]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class Index(DeferredPacket, Info):
    """Data structure for a traced **TCP flow**, as an index entry.

    See Also:
        * element from :attr:`pcapkit.foundation.traceflow.traceflow.TraceFlow.index`
          *tuple*
        * :term:`trace.tcp.index`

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
    #: Flow label, built from the packet that opened the flow, cf.
    #: :meth:`TCP.trace <pcapkit.foundation.traceflow.tcp.traceflow.TCP.trace>`.
    label: 'str'
    #: Frame index of the packets travelling in the direction that opened the
    #: flow, in capture order. That endpoint is the one the :attr:`label` names
    #: first, so ``frame_number in index.forward`` answers "which way did this
    #: packet go" without having to take the label apart.
    forward: 'tuple[int, ...]'
    #: Frame index of the packets travelling the other way, in capture order.
    #: Empty when tracing unidirectionally, in which case
    #: :attr:`forward` ``==`` :attr:`index`.
    reverse: 'tuple[int, ...]'
    #: Reassembled datagrams of the conversation's **application layer**, one
    #: per direction and acknowledgement number, or :data:`None` when the tracer
    #: was not asked for it (``analyze=False``, the default).
    #:
    #: Reassembled on the first read, not when the flow is finalised, and each
    #: datagram's own
    #: :attr:`~pcapkit.foundation.reassembly.tcp.data.Datagram.packet` is parsed
    #: later still -- the same postponement at each layer, so a caller that only
    #: wanted frame numbers pays for none of it.
    packet: 'Optional[tuple[TCP_Datagram, ...]]'

    if TYPE_CHECKING:
        # NOTE: on one line, for the reason given on :class:`Buffer` above.
        def __init__(self, fpout: 'Optional[str]', index: 'tuple[int, ...]', label: 'str', forward: 'tuple[int, ...]', reverse: 'tuple[int, ...]', packet: 'Optional[tuple[TCP_Datagram, ...] | Deferred]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long
