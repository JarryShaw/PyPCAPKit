# -*- coding: utf-8 -*-
# pylint: disable=import-outside-toplevel
"""Follow SCTP Associations
==============================

.. module:: pcapkit.foundation.traceflow.sctp.traceflow

:mod:`pcapkit.foundation.traceflow.sctp.traceflow` is the interface to trace
SCTP associations as flows from a series of packets.

.. versionadded:: 1.11.0

"""
import sys
from typing import TYPE_CHECKING, Generic, overload

from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
from pcapkit.dumpkit.common import DumpFormat
from pcapkit.foundation.traceflow.data import Deferred
from pcapkit.foundation.traceflow.sctp.data import (_AT, Buffer, BufferID, Direction, End, Index,
                                                    Packet)
from pcapkit.foundation.traceflow.traceflow import TraceFlowBase
from pcapkit.protocols.transport.sctp.protocol import SCTP as SCTP_Protocol
from pcapkit.utilities.logging import get_logger

__all__ = ['SCTP']

if TYPE_CHECKING:
    from typing import Literal, Optional

    from dictdumper.dumper import Dumper

    from pcapkit.foundation.reassembly.sctp.reassembly import SCTP as SCTP_Reassembly

#: logging.Logger: Module-level logger, a child of the package-wide
#: :data:`pcapkit.utilities.logging.logger`.
logger = get_logger(__name__)

#: Chunk types whose Initiate Tag is their sender's own Verification Tag.
_INITIATES = (Enum_Chunk.Initiation, Enum_Chunk.Initiation_Acknowledgement)
#: Chunk types that end their association (:rfc:`9260#section-9.1`, :rfc:`9260#section-9.2`).
_ENDS = (Enum_Chunk.Abort, Enum_Chunk.Shutdown_Complete)


class SCTP(TraceFlowBase[BufferID, Buffer, Index, Packet[_AT]], Generic[_AT]):
    """Trace SCTP associations as flows.

    Args:
        fout: output path
        format: output format
        byteorder: output file byte order
        nanosecond: output nanosecond-resolution file flag
        bidirectional: trace both directions of an association as one flow
        analyze: reassemble each flow's user messages, so that
            :attr:`Index.packet <pcapkit.foundation.traceflow.sctp.data.Index.packet>`
            can be read
        timeout: idle timeout in seconds, on the capture's clock; :data:`None`
            keeps every flow until :meth:`finish`

    Note:
        A flow is an **association**, found by its Verification Tags rather than
        by addresses, since a multi-homed endpoint sends from and to several
        (:rfc:`9260#section-6.4`). Each endpoint's tag is the Initiate Tag it
        sent, and every packet sent to it carries that tag
        (:rfc:`9260#section-8.5`): an INIT carries ``0`` and names its sender's
        tag, an INIT ACK names both, and an ABORT or SHUTDOWN COMPLETE with its
        T bit set reflects its sender's own (:rfc:`9260#section-8.5.1`). Learning
        both tags from INIT and INIT ACK pairs the two directions as one flow, by
        default, as TCP's are. Leaving the addresses out has a cost: two
        associations between different hosts that share both ports and both
        Verification Tags are one flow, which a SHUTDOWN COMPLETE or an ABORT on
        either ends, as Wireshark's ``sctp.assoc_index`` merges them too.

        A flow ends on a packet bundling an ABORT or a SHUTDOWN COMPLETE chunk,
        after which neither endpoint holds the association
        (:rfc:`9260#section-9`); otherwise at :meth:`finish`, the end of the
        capture, or, given a ``timeout``, once that many seconds of the capture's
        clock pass without one of its packets
        (:meth:`~pcapkit.foundation.traceflow.traceflow.TraceFlow.advance`).
        Tracing unidirectionally, that packet ends the other direction's flow as
        well.

        Where a capture sees no INIT ACK, as one starting mid-association does,
        nothing ties the two tags together, so each direction is a flow of its
        own. In an INIT collision (:rfc:`9260#section-5.2.1`), one of the two
        INITs stays in a flow of its own, opened before the INIT ACKs tied it to
        the other.

    Note:
        With ``analyze=True`` a flow also carries its **user messages**:
        :attr:`Index.packet <pcapkit.foundation.traceflow.sctp.data.Index.packet>`
        holds each message reassembled from its DATA or I-DATA chunks, each with
        its user data parsed on demand. The tracer feeds every such chunk to
        :class:`~pcapkit.foundation.reassembly.sctp.reassembly.SCTP`, as TCP's
        feeds its reassembler, which also reports a message one chunk carries
        whole.

    .. versionadded:: 1.11.0

    """

    if TYPE_CHECKING:
        #: Each direction learnt from an open flow's packets, to that flow's
        #: buffer ID.
        _dirs: 'dict[Direction, BufferID]'

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Protocol name of current flow tracing object.
    __protocol_name__ = 'SCTP'
    #: Protocol of current flow tracing object.
    __protocol_type__ = SCTP_Protocol

    ##########################################################################
    # Methods.
    ##########################################################################

    def make_bufid(self, packet: 'Packet[_AT]') -> 'BufferID':
        """Derive the buffer ID a packet belongs to.

        Arguments:
            packet: a flow packet (:term:`trace.sctp.packet`)

        Returns:
            The buffer ID of the open flow a direction of the packet was learnt
            for (see :meth:`_directions`); otherwise that of the flow the packet
            would open, its source port and the tag its sender is known by, then
            its destination port and the tag its receiver is known by, a tag it
            does not show :data:`None`.

        """
        opening, same, _ = self._directions(packet)
        found = self._lookup(same)
        return opening if found is None else found[0]

    def dump(self, packet: 'Packet[_AT]') -> 'None':
        """Dump frame to output files.

        Arguments:
            packet: a flow packet (:term:`trace.sctp.packet`)

        The flow's output file is kept open for its next frame, as
        :meth:`~pcapkit.foundation.traceflow.traceflow.TraceFlow._write`
        describes, unless the frame ends the flow. Such a frame is written
        before the flow is finalised, so its callbacks find every frame its index
        entry lists in the file.

        """
        bufid, ends = self._record(packet)
        self._write(self._buffer[bufid].fpout, packet.frame, f'Frame {packet.index}', hold=not ends)
        for ended in ends:
            self._finalise(ended)

    @overload
    def trace(self, packet: 'Packet[_AT]', *, output: 'Literal[True]' = ...) -> 'Dumper': ...
    @overload
    def trace(self, packet: 'Packet[_AT]', *, output: 'Literal[False]' = ...) -> 'str': ...

    def trace(self, packet: 'Packet[_AT]', *, output: 'bool' = False) -> 'Dumper | str':
        """Trace packets.

        Arguments:
            packet: a flow packet (:term:`trace.sctp.packet`)
            output: flag if has formatted dumper

        Returns:
            If ``output`` is :data:`True`, returns the initiated
            :class:`~dictdumper.dumper.Dumper` object, which will dump data to
            the output file named after the flow label; otherwise, returns the
            flow label itself.

        Notes:
            The flow label is formatted as following, as
            :meth:`~pcapkit.foundation.traceflow.traceflow.TraceFlow._make_label`
            builds it from the packet that **opened** the flow:

            .. code-block:: python

               f'{packet.src}_{packet.srcport}-{packet.dst}_{packet.dstport}-{packet.timestamp}'

        """
        bufid, ends = self._record(packet)
        buffer = self._buffer[bufid]
        for ended in ends:
            self._finalise(ended)
        return buffer.fpout if output else buffer.label

    def finish(self) -> 'None':
        """Finalise every flow still being traced.

        Idempotent: it drains the buffer, so a second call finds nothing to do.
        It also closes every output file still kept open, as
        :meth:`TraceFlow.finish <pcapkit.foundation.traceflow.traceflow.TraceFlow.finish>`
        does, even when a callback raises: the flow it was handed is finalised,
        and the flows after it stay in the buffer, unfinalised, for a later call.

        """
        try:
            for bufid in list(self._buffer):
                self._finalise(bufid)
        finally:
            self.__cached__['submit'] = None
            super().finish()

    def submit(self) -> 'tuple[Index, ...]':
        """Submit traced SCTP flows.

        Returns:
            Traced SCTP flows (:term:`trace.sctp.index`), the open ones first,
            which have not fired their callbacks; :meth:`finish` is what does
            that. With ``analyze=True``, an open flow's
            :attr:`Index.packet <pcapkit.foundation.traceflow.sctp.data.Index.packet>`
            holds its messages as they stood when it was first read, as TCP's
            does (see :meth:`TCP.submit
            <pcapkit.foundation.traceflow.tcp.traceflow.TCP.submit>`).

        """
        if (cached := self.__cached__.get('submit')) is not None:
            return cached

        ret_submit = (*map(self._make_index, self._buffer.values()), *self._stream)
        logger.debug('submitted %d SCTP flow(s), %d still open', len(ret_submit), len(self._buffer))

        self.__cached__['submit'] = ret_submit
        return ret_submit

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, *, fout: 'str' = './tmp',
                 format: 'DumpFormat' = DumpFormat.PCAP,  # pylint: disable=redefined-builtin
                 byteorder: 'Literal["little", "big"]' = sys.byteorder,
                 nanosecond: 'bool' = False, bidirectional: 'bool' = True,
                 analyze: 'bool' = False, timeout: 'Optional[float]' = None) -> 'None':
        """Initialise instance.

        Arguments:
            fout: output root path, made if missing
            format: output format, a :class:`~pcapkit.dumpkit.common.DumpFormat`
                member, or the :class:`str` it equals
            byteorder: output file byte order
            nanosecond: output nanosecond-resolution file flag
            bidirectional: whether the two directions of an association are one
                flow
            analyze: whether to reassemble each flow's user messages
            timeout: idle timeout in seconds, on the capture's clock;
                :data:`None` keeps every flow until :meth:`finish`

        .. versionchanged:: 1.13.0

           ``format`` is a :class:`~pcapkit.dumpkit.common.DumpFormat` member, and a
           :class:`str` is read as the member it equals (:issue:`4456`).

        """
        self._dirs = {}
        super().__init__(fout=fout, format=format, byteorder=byteorder, nanosecond=nanosecond,
                         bidirectional=bidirectional, analyze=analyze, timeout=timeout)

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _record(self, packet: 'Packet[_AT]') -> 'tuple[BufferID, tuple[BufferID, ...]]':
        """Record a packet in its flow, opening the flow if none is open.

        Arguments:
            packet: a flow packet (:term:`trace.sctp.packet`)

        Returns:
            The flow's buffer ID, and those of the flows the packet ends, which
            :meth:`trace` then finalises at once and :meth:`dump` once the frame
            is written: none, its own, or, tracing unidirectionally, its own and
            the other direction's, if traced.

        """
        self.__cached__['submit'] = None
        # time out the flows this packet's timestamp leaves idle, its own included
        self.advance(packet.timestamp)

        opening, same, opposite = self._directions(packet)
        found = self._lookup(same)
        if found is None:
            bufid, forward = opening, True
            label = self._make_label(packet)
            logger.debug('new SCTP flow %s', label)
            self._buffer[bufid] = Buffer(
                fpout=self._make_fpout(label, packet.protocol),
                index=[],
                label=label,
                forward=[],
                reverse=[],
                directions={},
                reassembly=self._make_reassembly(),
            )
        else:
            bufid, forward = found

        buffer = self._buffer[bufid]
        buffer.index.append(packet.index)
        (buffer.forward if forward else buffer.reverse).append(packet.index)
        self._touch(bufid, packet.timestamp)

        for direction in same:
            self._learn(direction, bufid, forward)
        # the other direction is this flow's reverse, or, unidirectionally, the flow it
        # was learnt for
        if self._bidir:
            peer = bufid  # type: Optional[BufferID]
        else:
            peer = next((self._dirs[direction] for direction in opposite
                         if self._dirs.get(direction, bufid) != bufid), None)
        if peer is not None:
            for direction in opposite:
                if direction not in same:
                    self._learn(direction, peer, not forward if self._bidir else True)

        if buffer.reassembly is not None:
            for chunk in packet.user_data:
                buffer.reassembly(chunk)

        if not any(chunk in _ENDS for chunk in packet.chunks):
            return bufid, ()
        if peer is None or peer == bufid:
            return bufid, (bufid,)
        return bufid, (bufid, peer)

    @staticmethod
    def _directions(packet: 'Packet[_AT]') -> 'tuple[BufferID, list[Direction], list[Direction]]':
        """Tell the directions a packet shows, by the ends its tags name.

        Arguments:
            packet: a flow packet (:term:`trace.sctp.packet`)

        Returns:
            The buffer ID a flow the packet opens takes, then the names of the
            direction it travels in, its receiver's end before its sender's, each
            only where the packet shows that end's tag, then the same names of
            the other direction.

        Its receiver's tag is the packet's Verification Tag, but for an INIT,
        which carries ``0``, and an ABORT or SHUTDOWN COMPLETE with its T bit
        set, which carries its sender's own. Its sender's is the Initiate Tag of
        an INIT or INIT ACK, or that reflected tag (:rfc:`9260#section-8.5.1`).

        """
        sport, dport, vtag = packet.srcport, packet.dstport, packet.vtag
        kind = next((chunk for chunk in packet.chunks if chunk in _INITIATES), None)
        sender = receiver = None  # type: Optional[End]
        if kind == Enum_Chunk.Initiation:
            if packet.init_tag is not None:
                sender = (sport, packet.init_tag, dport)
        elif packet.reflected:
            sender = (sport, vtag, dport)
        else:
            receiver = (dport, vtag, sport)
            if kind is not None and packet.init_tag is not None:
                sender = (sport, packet.init_tag, dport)
        # NOTE: an INIT too short for its Initiate Tag is known by its Verification Tag alone.
        if sender is None and receiver is None:
            receiver = (dport, vtag, sport)

        same = []  # type: list[Direction]
        if receiver is not None:
            same.append((receiver, True))
        if sender is not None:
            same.append((sender, False))
        opening = (sport, None if sender is None else sender[1],
                   dport, None if receiver is None else receiver[1])
        return opening, same, [(end, not inbound) for (end, inbound) in same]

    def _lookup(self, same: 'list[Direction]') -> 'Optional[tuple[BufferID, bool]]':
        """Find the open flow a packet's direction was learnt for.

        Arguments:
            same: the names of the packet's direction (see :meth:`_directions`)

        Returns:
            The flow's buffer ID and whether the packet goes :attr:`forward
            <pcapkit.foundation.traceflow.sctp.data.Buffer.forward>` in it, by the
            first name learnt; or :data:`None` if none is.

        So the receiver's tag wins where the two disagree, as they do in an INIT
        collision, since the receiver checks it (:rfc:`9260#section-8.5`).

        """
        for direction in same:
            bufid = self._dirs.get(direction)
            if bufid is not None:
                return bufid, self._buffer[bufid].directions[direction]
        return None

    def _learn(self, direction: 'Direction', bufid: 'BufferID', forward: 'bool') -> 'None':
        """Learn a direction for an open flow, unlearning it for any other.

        Arguments:
            direction: the direction's name (see :meth:`_directions`)
            bufid: buffer ID of the flow
            forward: whether its packets go
                :attr:`forward <pcapkit.foundation.traceflow.sctp.data.Buffer.forward>`

        """
        known = self._dirs.get(direction)
        if known is not None and known != bufid:
            self._buffer[known].directions.pop(direction, None)
        self._dirs[direction] = bufid
        self._buffer[bufid].directions[direction] = forward

    def _finalise(self, bufid: 'BufferID') -> 'Index':
        """Finalise a flow, unlearning its directions.

        Arguments:
            bufid: buffer identifier of the flow to finalise

        Returns:
            The flow's index entry, as
            :meth:`TraceFlow._finalise <pcapkit.foundation.traceflow.traceflow.TraceFlow._finalise>`
            reports it. A packet showing a direction it was found by opens a new
            flow after this.

        """
        # _learn keeps each direction in the buffer of the one flow _dirs maps it to
        for direction in self._buffer[bufid].directions:
            del self._dirs[direction]
        return super()._finalise(bufid)

    def _make_index(self, buffer: 'Buffer') -> 'Index':
        """Report a flow's buffer as its index entry.

        Arguments:
            buffer: a flow buffer (:term:`trace.sctp.buffer`)

        Returns:
            The flow's :term:`index <trace.sctp.index>` entry, its reassembler, if
            any, in a :class:`~pcapkit.foundation.traceflow.data.Deferred`
            unflushed: reading ``packet`` is what asks it for its messages, and
            their own ``packet`` is parsed later still.

        """
        return Index(
            fpout=self._output_path(buffer.label),
            index=tuple(buffer.index),
            label=buffer.label,
            forward=tuple(buffer.forward),
            reverse=tuple(buffer.reverse),
            packet=None if buffer.reassembly is None else Deferred(buffer.reassembly),
        )

    def _make_reassembly(self) -> 'Optional[SCTP_Reassembly]':
        """Build the reassembler a new flow will feed, if analysis was asked for.

        Returns:
            A :class:`~pcapkit.foundation.reassembly.sctp.reassembly.SCTP`
            reassembler of this flow's own, or :data:`None` when ``analyze`` is
            off.

        It is built as :meth:`TCP._make_reassembly
        <pcapkit.foundation.traceflow.tcp.traceflow.TCP._make_reassembly>` builds
        TCP's, with ``strict=False`` and the stops and context of
        :attr:`self._parse_keywords
        <pcapkit.foundation.traceflow.traceflow.TraceFlow._parse_keywords>`.

        """
        if not self._analyze:
            return None

        # NOTE: imported here, since at module scope this sibling-subpackage edge joins the
        # ``foundation.extraction`` import cycle.
        from pcapkit.foundation.reassembly.sctp.reassembly import SCTP as SCTP_Reassembly

        reassembly = SCTP_Reassembly(strict=False)
        reassembly._parse_keywords = dict(self._parse_keywords)
        return reassembly
