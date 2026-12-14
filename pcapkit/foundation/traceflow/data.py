# -*- coding: utf-8 -*-
"""shared data models for flow tracing

.. versionremoved:: 1.7.0

   ``pcapkit.foundation.traceflow.data.data``, with no alias: the module moved here.
   The ``TCP_*`` data models ``pcapkit.foundation.traceflow.data`` collected, with no
   alias: they are in :mod:`pcapkit.foundation.traceflow.tcp.data`
   (:issue:`2882`).

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import Info, info_final

__all__ = ['TraceFlowData', 'Deferred', 'FrameRecord']

if TYPE_CHECKING:
    from decimal import Decimal
    from typing import Any, Mapping, Optional, SupportsIndex

    from pcapkit.foundation.reassembly.sctp.data import Datagram as SCTP_Datagram
    from pcapkit.foundation.reassembly.sctp.reassembly import SCTP as SCTP_Reassembly
    from pcapkit.foundation.reassembly.tcp.data import Datagram as TCP_Datagram
    from pcapkit.foundation.reassembly.tcp.reassembly import TCP as TCP_Reassembly
    from pcapkit.foundation.traceflow.ip.data import Index as IP_Index
    from pcapkit.foundation.traceflow.sctp.data import Index as SCTP_Index
    from pcapkit.foundation.traceflow.tcp.data import Index as TCP_Index
    from pcapkit.foundation.traceflow.udp.data import Index as UDP_Index
    from pcapkit.protocols.misc.pcap.frame.data import FrameInfo as Data_FrameInfo


class Deferred:
    """A postponed reassembly of a traced TCP or SCTP flow's application layer.

    A traced TCP flow's ``packet`` is the application-layer payload of the
    conversation, as reassembled datagrams -- one per direction and
    acknowledgement number, see :class:`~pcapkit.foundation.traceflow.tcp.traceflow.TCP`.
    A traced SCTP flow's is the association's reassembled user messages, see
    :class:`~pcapkit.foundation.traceflow.sctp.traceflow.SCTP`.
    Producing it means reassembling the
    stream, which is neither free nor wanted by most callers of a *tracer* -- so
    the flow keeps the reassembler it was fed and this holds it until somebody
    reads
    :attr:`Index.packet <pcapkit.foundation.traceflow.tcp.data.Index.packet>`, or
    :attr:`Index.packet <pcapkit.foundation.traceflow.sctp.data.Index.packet>`.

    Note:
        Deliberately not
        :class:`pcapkit.foundation.reassembly.data.Deferred`, and not shared
        with it. That one postpones a single ``analyze()`` call over bytes already
        in hand; this postpones a *submit* over a reassembler's buffers. The
        reassembly and flow tracing subpackages are siblings, and the flow tracer
        reaches the reassembler only lazily, when ``analyze`` asks for one, so the
        few lines are written in each rather than one importing the other -- the
        same reason their ``data.py`` modules mirror each other instead of
        merging.

    Args:
        reassembly: The flow's own
            :class:`~pcapkit.foundation.reassembly.tcp.reassembly.TCP` or
            :class:`~pcapkit.foundation.reassembly.sctp.reassembly.SCTP` reassembler,
            fed the segments or chunks of this flow as they were traced.

    .. versionchanged:: 1.11.0

       Holds an SCTP flow's reassembler too (:issue:`3198`).

    """

    __slots__ = ('reassembly',)

    def __init__(self, reassembly: 'TCP_Reassembly | SCTP_Reassembly') -> 'None':
        self.reassembly = reassembly

    def __call__(self) -> 'tuple[TCP_Datagram, ...] | tuple[SCTP_Datagram, ...]':
        """Run the postponed reassembly.

        Returns:
            The flow's reassembled datagrams: a TCP conversation's, one per
            direction and acknowledgement number, or an SCTP association's user
            messages. Each carries its *own* postponed analysis in its
            ``packet``, as :attr:`Datagram.packet
            <pcapkit.foundation.reassembly.tcp.data.Datagram.packet>` does, so
            parsing the payload as an application-layer protocol is still not
            paid for until that is read in turn.

        """
        return self.reassembly.datagram


#: Each attribute a :class:`FrameRecord` carries beside its mapping, to the
#: dunder key holding it, which iteration, ``len()`` and the dumps leave out.
_RECORD = {'packet': '__packet__', 'frame_info': '__frame_info__', 'time_epoch': '__time_epoch__'}


@info_final
class FrameRecord(Info):
    """A frame as a third-party engine's flow tracing adapter reports it.

    The mapping is the engine's own dissection of the frame, which every trace
    format that takes a mapping writes unchanged. Beside it, as
    attributes the mapping does not show, it carries what the PCAP trace dumper
    reads of a frame -- :meth:`PCAPIO._append_value
    <pcapkit.dumpkit.pcap.PCAPIO._append_value>` takes ``packet``,
    ``frame_info`` and ``time_epoch`` -- so a ``'pcap'`` trace writes the
    frame's record too (:issue:`1507`). A key of the mapping and an attribute
    of the same name stay apart: ``record['packet']`` is the engine's, and
    ``record.packet`` the frame's captured octets.

    Args:
        mapping: The engine's dissection of the frame.
        packet: The frame's captured octets.
        frame_info: The frame's PCAP record header.
        time_epoch: The frame's exact UNIX timestamp.

    .. versionchanged:: 1.6.0

       An :class:`~pcapkit.corekit.infoclass.Info` rather than a :obj:`dict`
       subclass, so it is immutable and no :obj:`dict`. :meth:`to_dict`
       exports the mapping alone, as any :class:`~pcapkit.corekit.infoclass.Info`
       exports its keys, and drops the ``packet``, ``frame_info`` and
       ``time_epoch`` attributes (:issue:`2726`).

    """

    #: The dunder keys holding the attributes, which ``repr`` and ``str``
    #: leave out as well.
    __excluded__ = list(_RECORD.values())

    # NOTE: annotated for the type checker alone, since the attributes are no
    # fields of the mapping, which is the engine's.
    if TYPE_CHECKING:
        #: The frame's captured octets.
        packet: 'bytes'
        #: The frame's PCAP record header, with the fraction in the capture's own
        #: resolution.
        frame_info: 'Data_FrameInfo'
        #: The frame's exact UNIX timestamp, from which
        #: :meth:`PCAPIO._make_timestamp <pcapkit.dumpkit.pcap.PCAPIO._make_timestamp>`
        #: tells which resolution ``frame_info.ts_usec`` is in. A
        #: :class:`~decimal.Decimal`, since only that settles it exactly.
        time_epoch: 'Decimal'

    def __init__(self, mapping: 'Mapping[str, Any]', *, packet: 'bytes',
                 frame_info: 'Data_FrameInfo', time_epoch: 'Decimal') -> 'None':
        super().__init__(mapping)
        self.__dict__.update(zip(_RECORD.values(), (packet, frame_info, time_epoch)))

    def __getattribute__(self, name: 'str') -> 'Any':
        """Read an attribute, taking :attr:`packet`, :attr:`frame_info` and
        :attr:`time_epoch` from the keys holding them.

        So a mapping key of the same name never stands in for one of them.

        Args:
            name: Attribute name.

        Raises:
            AttributeError: If ``name`` is one of them and the record carries
                none, as one :meth:`from_dict` builds from a mapping.

        """
        key = _RECORD.get(name)
        if key is None:
            return super().__getattribute__(name)
        try:
            return super().__getattribute__('__dict__')[key]
        except KeyError:
            raise AttributeError(f'{type(self).__name__!r} object has no attribute {name!r}') from None

    def __reduce_ex__(self, protocol: 'SupportsIndex') -> 'tuple[Any, ...]':
        """Reduce to a call of :func:`_frame_record`, under every protocol.

        A release before 1.6.0 reduces a record to it as well, so a pickle
        loads on either side of 1.6.0.

        Args:
            protocol: Pickle protocol in use, which does not change the reduction.

        Returns:
            ``(_frame_record, (mapping, packet, frame_info, time_epoch))``.

        """
        return _frame_record, (dict(self), self.packet, self.frame_info, self.time_epoch)


def _frame_record(mapping: 'Mapping[str, Any]', packet: 'bytes',
                  frame_info: 'Data_FrameInfo', time_epoch: 'Decimal') -> 'FrameRecord':
    """Rebuild a pickled :class:`FrameRecord`.

    Its pickles call this under every protocol, as those of a release before
    1.6.0 do.

    Args:
        mapping: The engine's dissection of the frame.
        packet: The frame's captured octets.
        frame_info: The frame's PCAP record header.
        time_epoch: The frame's exact UNIX timestamp.

    Returns:
        The frame record.

    """
    return FrameRecord(mapping, packet=packet, frame_info=frame_info, time_epoch=time_epoch)


@info_final
class TraceFlowData(Info):
    """Data storage for flow tracing.

    Each built-in field is :data:`None` when its flow tracing is disabled. Every
    other enabled flow tracer adds a field of its own, under the name it is
    registered by in :attr:`Extractor.__traceflow__
    <pcapkit.foundation.extraction.Extractor.__traceflow__>`, iterated after the
    built-ins in the order given.

    .. versionchanged:: 1.7.0

       Takes a field for each enabled flow tracer beyond TCP's (:issue:`2843`).

    .. versionchanged:: 1.10.0

       Takes ``udp`` and ``ip`` fields (:issue:`2956`).

    .. versionchanged:: 1.11.0

       Takes an ``sctp`` field (:issue:`3198`).

    """

    #: TCP traced flows.
    tcp: 'tuple[TCP_Index, ...]'
    #: UDP traced flows.
    #:
    #: .. versionadded:: 1.10.0
    udp: 'tuple[UDP_Index, ...]'
    #: IP traced conversations.
    #:
    #: .. versionadded:: 1.10.0
    ip: 'tuple[IP_Index, ...]'
    #: SCTP traced associations.
    #:
    #: .. versionadded:: 1.11.0
    sctp: 'tuple[SCTP_Index, ...]'

    def __init__(self, tcp: 'Optional[tuple[TCP_Index, ...]]' = None,  # pylint: disable=super-init-not-called
                 udp: 'Optional[tuple[UDP_Index, ...]]' = None,
                 ip: 'Optional[tuple[IP_Index, ...]]' = None,
                 sctp: 'Optional[tuple[SCTP_Index, ...]]' = None,
                 **kwargs: 'Optional[tuple[Any, ...]]') -> 'None':
        self.__update__(tcp=tcp, udp=udp, ip=ip, sctp=sctp, **kwargs)
        self.__post_init__()
