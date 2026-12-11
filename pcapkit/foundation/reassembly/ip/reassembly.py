# -*- coding: utf-8 -*-
"""IP Datagram Reassembly
============================

.. module:: pcapkit.foundation.reassembly.ip.reassembly

:mod:`pcapkit.foundation.reassembly.ip.reassembly` contains
:class:`~pcapkit.foundation.reassembly.ip.reassembly.IP`
only, which reconstructs fragmented IP packets back to
origin. The implementation follows the IP reassembly
procedure introduced in :rfc:`791`, using ``RCVBT``
(fragment received bit table). :rfc:`815` explains another
algorithm, replacing ``RCVBT``, but this implementation
uses the elder one.

"""
import bisect
import sys
from functools import partial
from typing import TYPE_CHECKING, Generic

from pcapkit.corekit.const.ip_header import IP_MAX_LENGTH
from pcapkit.foundation.analysis.ip import _analyze_payload
from pcapkit.foundation.reassembly.data import Completion
from pcapkit.foundation.reassembly.ip.data import (_AT, Buffer, BufferID, Datagram, DatagramID,
                                                   Deferred, Packet)
from pcapkit.foundation.reassembly.reassembly import ReassemblyBase
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous
from pcapkit.utilities.logging import get_logger

if TYPE_CHECKING:
    from typing import Optional, Type

    from pcapkit.const.reg.transtype import TransType
    from pcapkit.protocols.internet.ip.protocol import IP as IP_Protocol

__all__ = ['IP']

#: logging.Logger: Module-level logger, a child of the package-wide
#: :data:`pcapkit.utilities.logging.logger`.
logger = get_logger(__name__)


class IP(ReassemblyBase[Packet[_AT], Datagram[_AT], BufferID, Buffer[_AT]], Generic[_AT]):  # pylint: disable=abstract-method
    """Reassembly for IP payload.

    Args:
        strict: if :data:`True`, report a datagram that is not completely
            reassembled as the tuple of its received runs, empty if none was;
            otherwise as one contiguous payload, its holes zero-filled -- or,
            while the total length is unknown, only the prefix up to the first
            hole. Receipt is tracked in 8-octet blocks, and only the partial
            last block of the fragment ending the datagram counts as received --
            a non-final fragment's, a final fragment's once a later one moves
            the end, or a snaplen-truncated or buffer-clipped fragment's, does
            not: it is left out of the runs and ends the prefix, but once the
            total length is known the contiguous payload keeps its real octets,
            with only the rest of the hole zero-filled. A datagram longer than
            its length field can declare is never complete
        store: if store reassembled datagram in memory, i.e.,
            :attr:`self._dtgram <pcapkit.foundation.reassembly.reassembly.Reassembly._dtgram>`
            (if not, datagram will be discarded after callback)
        timeout: reassembly timeout in seconds, on the capture's own clock;
            :data:`None` selects the protocol's
            :attr:`__timeout__ <pcapkit.foundation.reassembly.reassembly.Reassembly.__timeout__>`
            default

    Important:
        This class is not intended to be instantiated directly,
        but rather used as a base class for the protocol-aware
        reassembly classes.

    .. versionchanged:: 1.5.0

       An overlapping fragment that disagrees with octets already received
       overwrites them, as :rfc:`791` asks, and the disagreement is recorded in
       :attr:`Datagram.conflict
       <pcapkit.foundation.reassembly.ip.data.Datagram.conflict>`
       (:issue:`477`). An incomplete buffer expires
       after ``timeout`` seconds of capture time, 60 by default for both IPv4
       and IPv6. A datagram with fragment offset zero and **MF** (**M** in
       IPv6) clear is reported even when its BUFID is already buffered,
       rather than dropped (:issue:`2270`).

    .. versionchanged:: 1.6.0

       A subclass setting :attr:`__discard_overlap__` abandons a datagram on an
       overlapping fragment instead of overwriting, and
       :class:`~pcapkit.foundation.reassembly.ipv6.reassembly.IPv6` does (:issue:`2547`).

    .. versionchanged:: 1.10.0

       A datagram with fragment offset zero and **MF** clear is not reported
       unless :attr:`__isolate_atomic__` is set, so IPv4 reassembly reports
       fragmented datagrams only (:issue:`2961`). It still releases the buffer
       its BUFID names, except with :data:`~pcapkit.utilities.config.MIMIC` at
       ``'wireshark'`` or ``'scapy'`` (:issue:`3231`). With ``'wireshark'`` it
       is ignored whatever :attr:`__isolate_atomic__` says (:issue:`3224`), and
       with ``'scapy'`` it joins that buffer where :attr:`__isolate_atomic__` is
       set (:issue:`3257`). Under either, a ``timeout`` left out is
       :data:`math.inf`.

       A fragment after which the datagram would end before octets received
       for it abandons the datagram where :attr:`__discard_overlap__` is set,
       and otherwise has those octets reported through
       :func:`~pcapkit.utilities.conformance.anomalous` (:issue:`3275`). With
       ``'wireshark'``, no datagram is abandoned, the first fragment with
       **MF** clear fixes the total data length, and an octet several
       fragments hold comes from the one with the lowest offset, the earliest
       of equal ones (:issue:`3227`).

       A fragment with **MF** clear that moves the datagram's end leaves the
       partial last block of the one that ended it a hole, unless a fragment
       held that block whole, so the datagram waits for the rest of that block
       (:issue:`3287`).

       With ``'wireshark'``, a fragment the capture cut short, holding fewer
       octets than its header declares, stays out of reassembly
       (:issue:`3288`), and so does one that carries no data (:issue:`3356`).

       A fragment whose Total Length is not 0 but less than its header length
       declares no data, so it stays out of reassembly, reported through
       :func:`~pcapkit.utilities.conformance.anomalous`, rather than set the
       total data length. With ``'scapy'``, it is lined up by that length and
       holds every octet after its header (:issue:`3353`).

       With ``'scapy'``, where :attr:`__discard_overlap__` is unset, as for
       IPv4, a datagram completes only at a fragment with **MF** clear, and is
       abandoned there unless its fragments, in order of offset, each start
       where the lengths declared before them end; it then holds the octets
       each fragment holds, joined, those past that fragment included. Where
       it is set, as for IPv6, a datagram ends at the furthest octet received
       once a fragment with **M** clear has come (:issue:`3306`).

    """
    if TYPE_CHECKING:
        protocol: 'Type[IP_Protocol]'

    #: bool: Whether a datagram with fragment offset zero and **MF** clear is
    #: reassembled in isolation from the buffer its BUFID names. If not, it is a
    #: whole IPv4 datagram, which is not reported (:issue:`2961`) but releases
    #: that buffer, reported incomplete, as :rfc:`791#section-3.2` has it. The
    #: adapters hand one over only with **DF** clear, since
    #: :rfc:`6864#section-4.1` has an atomic datagram's ID ignored. With
    #: :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` or ``'scapy'``
    #: it releases nothing, as Wireshark's ``dissect_ip_v4``
    #: (:file:`epan/dissectors/packet-ip.c`) and Scapy's ``_defrag_ip_pkt``
    #: (:file:`scapy/layers/inet.py`) defragment only under **MF** or a non-zero
    #: offset (:issue:`3231`). IPv6 overrides this, since :rfc:`6946#section-4`
    #: processes an atomic fragment in isolation and keeps its buffer intact
    #: (:issue:`2270`).
    __isolate_atomic__: 'bool' = False

    #: bool: Whether a fragment overlapping another of its datagram abandons
    #: that datagram, reported as
    #: :attr:`Completion.OVERLAP <pcapkit.foundation.reassembly.data.Completion.OVERLAP>`,
    #: rather than overwriting the octets it overlaps. IPv4 overwrites them
    #: (:rfc:`791#section-3.2`); IPv6 overrides this, since
    #: :rfc:`8200#section-4.5` discards the datagram (:issue:`2547`). So does a
    #: fragment after which the datagram would end before octets received for
    #: it, which otherwise only has them reported (:issue:`3275`). With
    #: :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, neither
    #: abandons, as Wireshark's ``fragment_add_work``
    #: (:file:`epan/reassemble.c`) abandons no datagram (:issue:`3227`).
    #:
    #: With ``'scapy'``, unset follows Scapy's ``_defrag_ip_pkt``
    #: (:file:`scapy/layers/inet.py`): at a fragment with **MF** clear, a gap
    #: or an overlap among the datagram's fragments abandons it as
    #: :attr:`Completion.OVERLAP <pcapkit.foundation.reassembly.data.Completion.OVERLAP>`,
    #: as ``_defrag_iter_and_check_offsets`` raises ``BadFragments`` there. Set,
    #: an overlap still abandons, since ``defragment6``
    #: (:file:`scapy/layers/inet6.py`) concatenates it after a warning, a flag
    #: :issue:`3316` reads as unset; and a datagram ends at the furthest octet
    #: received, as ``defragment6`` never reads **M** (:issue:`3306`).
    #:
    #: .. versionadded:: 1.6.0
    __discard_overlap__: 'bool' = False

    ##########################################################################
    # Methods.
    ##########################################################################

    def reassembly(self, info: 'Packet[_AT]') -> 'None':
        """Reassembly procedure.

        Arguments:
            info: :term:`info` record of packets to be reassembled

        Note:
            A completed datagram's buffer is freed, as in the
            :rfc:`791#section-3.2` reassembly procedure, so a fragment of it
            that arrives afterwards -- a late duplicate, say -- opens a new
            buffer. The caller sees that buffer as a separate incomplete
            datagram, ``PARTIAL`` at the end of the capture or ``TIMEOUT`` if
            it expires first. This is intended, is permitted by
            :rfc:`8200#section-4.5`, and matches Linux, Zeek and Wireshark
            (:issue:`1507`).

        """
        # clear cache
        self._flag_n = False
        self.__cached__.clear()

        BUFID = info.bufid   # Buffer Identifier
        FO = info.fo         # Fragment Offset
        IHL = info.ihl       # Internet Header Length
        MF = info.mf         # More Fragments flag
        TL = info.tl         # Total Length
        TS = info.timestamp  # Capture timestamp, i.e. the only clock we have

        # This fragment's arrival is the evidence that capture time has reached
        # ``TS``, so it is the moment to abandon whatever the deadline has now
        # passed for -- including, deliberately, buffers this fragment does not
        # belong to.
        self.expire(TS)

        # A whole IPv4 datagram, fragment offset zero and MF clear, releases the
        # buffer its BUFID names (RFC 791, section 3.2) and enters none (#2961).
        # Wireshark and Scapy defragment only under MF or a non-zero offset, so
        # under their PCAPKIT_MIMIC it releases nothing (#3231).
        isolated = not FO and not MF
        if isolated and not self.__isolate_atomic__:
            if BUFID in self._buffer and config.MIMIC not in ('wireshark', 'scapy'):
                logger.debug('%s: releasing buffer %s on frame %d, a whole datagram',
                             self.name, BUFID, info.num)
                self._release(self._buffer.pop(BUFID), bufid=BUFID)
            return
        # An IPv6 atomic fragment "MUST" be processed in isolation, and fragments
        # queued under its BUFID "MUST NOT" be discarded (RFC 6946, section 4), so
        # it is reassembled apart from that buffer (#2270), but
        # PCAPKIT_MIMIC=wireshark ignores it as a whole IPv4 datagram (#3224), and
        # PCAPKIT_MIMIC=scapy has it join that buffer, as Scapy's ``defragment6``
        # groups fragments by Identification and never reads M (#3257).
        if isolated and config.MIMIC == 'wireshark':
            return
        # ``dissect_ip_v4`` and ``ipv6_reassemble_do`` reassemble a fragment only if
        # the capture holds every octet its header declares, so PCAPKIT_MIMIC=wireshark
        # leaves one the capture cut short out of reassembly (#3288).
        if config.MIMIC == 'wireshark' and self._cut_short(info):
            logger.debug('%s: leaving frame %d out, a fragment of buffer %s the capture cut short',
                         self.name, info.num, BUFID)
            return
        # ``dissect_ip_v4`` reassembles an IPv4 fragment only if ``ip_len > hlen``, and
        # ``dissect_fraghdr`` an IPv6 one only if ``frag_plen > 0``, so PCAPKIT_MIMIC=wireshark
        # leaves one that carries no data out too, rather than let an empty tail end its
        # datagram (#3356).
        if config.MIMIC == 'wireshark' and self._carries_no_data(info):
            logger.debug('%s: leaving frame %d out, a fragment of buffer %s that carries no data',
                         self.name, info.num, BUFID)
            return
        # A Total Length counts the header and the data (RFC 791, section 3.1), so one
        # below the header's declares no data, and its fragment stays out rather than
        # set the datagram's end before its own offset (#3353). ``dissect_ip_v4`` flags
        # it "Bogus IP length" and returns before ``fragment_add_check``; Scapy's
        # ``_defrag_ip_pkt`` lines it up by that length.
        below = self._below_header(info)
        if below and config.MIMIC != 'scapy':
            anomalous(f'{self.name}: datagram {BUFID[2]} from {BUFID[0]} to {BUFID[1]} leaves out a fragment '
                      f'whose Total Length {TL} is below its header length {IHL} (frame {info.num})')
            return
        joined = isolated and config.MIMIC == 'scapy'
        isolated = isolated and not joined

        # the header of the fragment at offset zero is the reassembled datagram's
        header = b'' if FO else self._rectify_header(info.header, BUFID[3])

        # initialise buffer with BUFID; the data buffer and ``RCVBT`` start
        # empty and grow with the fragments the buffer holds (#2957)
        buf: 'Buffer[_AT]'
        fresh = isolated or BUFID not in self._buffer
        if fresh:
            buf = Buffer(
                TDL=-1,                   # Total Data Length
                RCVBT=bytearray(),        # Fragment Received Bit Table
                index=[],                 # index record
                header=header,            # header buffer
                datagram=bytearray(),     # data buffer
                timestamp=TS,             # first-arriving fragment's clock reading
                conflict=[],              # conflicting octet ranges
                extent=[],                # merged fragments' extents
                fragment=[],              # merged fragments, under PCAPKIT_MIMIC=scapy
            )
            if not isolated:
                self._buffer[BUFID] = buf
        else:
            buf = self._buffer[BUFID]

        # append packet index
        buf.index.append(info.num)

        # The fragment's data length is what its header declares, but only the
        # octets the capture actually holds can be written: a snaplen-truncated
        # fragment carries fewer, and anything past the declared length is not
        # fragment data. The write is also clipped to the data buffer's largest
        # length, ``IP_MAX_LENGTH`` unless grown past it below.
        #
        # A Total Length of 0 declares nothing. It is what TCP segmentation
        # offload leaves in a capture taken on the sending host, and the
        # datagram then runs to the end of the captured frame (#1547).
        # Wireshark ("presumed TSO") substitutes that length for the field
        # before it reassembles anything, and so does this, whatever **MF** and
        # the offset say, rather than taking ``-IHL`` octets (#1555). Linux's
        # BIG TCP zeroes the field precisely because the datagram, header
        # included, outgrows the 65535 octets it can declare -- and such a
        # datagram never completes in a buffer of that length
        # (:meth:`_is_complete`). So the buffer grows past it, to hold the
        # datagram rather than clip it, ``RCVBT`` in step with it; it grows by an
        # octet even when the data alone would fit, since its growing is what
        # lifts the bound.
        #
        # With nothing declared, a snaplen cut cannot be seen in the length. A
        # non-final fragment's cut still shows, as a partial last block, which
        # is left unmarked below. A final fragment's cut cannot be told from a
        # whole one, since the frame's original length is not part of the
        # input, and the datagram comes out ``COMPLETE`` but short.
        if TL == 0:
            length = len(info.payload)
            extent = FO + length
            if self._header_overhead(IHL) + extent > IP_MAX_LENGTH:
                size = max(extent, IP_MAX_LENGTH + 1, len(buf.datagram))
                buf.datagram.extend(bytes(size - len(buf.datagram)))
                buf.RCVBT.extend(bytes((size + 7) // 8 - len(buf.RCVBT)))
        else:
            length = TL - IHL
        limit = max(len(buf.datagram), IP_MAX_LENGTH)
        held = max(min(len(info.payload), length, limit - FO), 0)
        payload = info.payload[:held]

        # put data into data buffer
        start = FO
        stop = FO + held

        # Grow the data buffer to hold this fragment, and ``RCVBT`` to one entry
        # per 8-octet block of it, its partial last block included (#1565).
        # Whatever either has not grown to is a hole.
        if held:
            buf.datagram.extend(bytes(max(stop - len(buf.datagram), 0)))
            buf.RCVBT.extend(bytes(max((stop + 7) // 8 - len(buf.RCVBT), 0)))

        # Find where this fragment disagrees with what the buffer already
        # holds *before* writing it -- ``buf.RCVBT`` and ``buf.TDL`` still
        # describe the state as every earlier fragment left it, which is
        # exactly what :meth:`_detect_conflicts` needs.
        conflicts = self._detect_conflicts(buf.RCVBT, buf.TDL, buf.datagram, payload, start, stop)
        if conflicts:
            buf.conflict.extend(conflicts)

        # The total data length once this fragment is merged. Each fragment with
        # MF clear sets it (RFC 791, section 3.2), but PCAPKIT_MIMIC=wireshark
        # keeps the first one's, as ``fragment_add_work`` sets ``datalen`` once
        # and flags a later tail ``FD_MULTIPLETAILS`` (#3227).
        wireshark = config.MIMIC == 'wireshark'
        scapy = config.MIMIC == 'scapy'
        tdl = buf.TDL
        if not MF and (tdl < 0 or not wireshark):
            tdl = FO + length
        # ``defragment6`` never reads M, joining every fragment it is given, so
        # under PCAPKIT_MIMIC=scapy an IPv6 datagram ends at the furthest octet
        # received once one with M clear has come, and none ends before octets
        # received for it (#3306). A hole it pads with ``X`` after a warning,
        # which is as unset (#3316): the datagram waits for it.
        if scapy and self.__discard_overlap__ and tdl >= 0:
            tdl = max(tdl, buf.TDL, FO + max(length, 0), buf.extent[-1][1] if buf.extent else 0)
        # the octets ``_defrag_ip_pkt`` joins, once a fragment with MF clear lines them up
        chained = None  # type: Optional[bytes]

        # :rfc:`8200#section-4.5` abandons a datagram, and discards every
        # fragment received for it, once one fragment overlaps another; it lets
        # an implementation drop an exact duplicate instead, which this does.
        # The span is the length the fragment declares, not the octets it
        # holds. A fresh buffer has no extent to overlap, so the ``pop`` below
        # never reaches an isolated one. ``fragment_add_work`` abandons none.
        # ``defragment6`` warns of an overlap, so PCAPKIT_MIMIC=scapy keeps this.
        if self.__discard_overlap__ and not wireshark:
            span = (FO, FO + max(length, 0), MF)
            other = self._find_overlap(buf.extent, span[0], span[1])
            if other is not None:
                if other == span and buf.datagram[start:stop] == payload:
                    return
                logger.debug('%s: abandoning buffer %s on frame %d, which overlaps '
                             'octets %d-%d', self.name, BUFID, info.num, other[0], other[1] - 1)
                self._release(self._buffer.pop(BUFID), bufid=BUFID, overlap=True)
                return
            # A fragment that would end the datagram before octets received for
            # it does not fit either, so it abandons the datagram too, rather
            # than complete it without them (#3275), unless PCAPKIT_MIMIC=scapy
            # has kept its end at the furthest octet received above.
            dropped = self._find_dropped(buf.extent, span, tdl, moved=tdl != buf.TDL)
            if dropped is not None:
                logger.debug('%s: abandoning buffer %s on frame %d, which ends it at octet %d, '
                             'before octets %d-%d', self.name, BUFID, info.num, tdl, *dropped)
                self._release(self._buffer.pop(BUFID), bufid=BUFID, overlap=True)
                return
            if span[1] > span[0]:
                bisect.insort(buf.extent, span)
            lead = start
        else:
            # Received octets past the total data length are dropped, as RFC 791
            # has it and as ``fragment_add_work`` does, flagging their fragment
            # ``FD_TOOLONGFRAGMENT``. RFC 791 is silent on them, so they are
            # reported (#3275). The span is the octets the fragment holds.
            span = (FO, stop, MF)
            if scapy:
                # ``_defrag_ip_pkt`` keeps every fragment, and at one with MF clear
                # lines them up by offset and declared length, dropping the buffer
                # on a gap or an overlap and otherwise joining the octets each holds,
                # those past this fragment included, with no warning (#3306). Under a
                # Total Length below the header's, ``IP.extract_padding`` takes every
                # octet after the header as the payload (#3353).
                buf.fragment.append((FO, length, bytes(info.payload if below else payload)))
                chained = None if MF else self._line_up(buf.fragment)
                if not MF and chained is None:
                    logger.debug('%s: abandoning buffer %s on frame %d, whose fragments leave '
                                 'a gap or an overlap', self.name, BUFID, info.num)
                    self._release(self._buffer.pop(BUFID), bufid=BUFID, overlap=True)
                    return
            else:
                dropped = self._find_dropped(buf.extent, span, tdl, moved=tdl != buf.TDL)
                if dropped is not None:
                    anomalous(f'{self.name}: datagram {BUFID[2]} from {BUFID[0]} to {BUFID[1]} ends at '
                              f'octet {tdl}, dropping octets {dropped[0]}-{dropped[1]} received for it '
                              f'(frame {info.num})')
            # ``fragment_add_work`` copies the fragments in order of offset, the
            # earliest-arrived first among equal ones, each only past the octets
            # copied before it: an arriving fragment leaves alone what one at or
            # below its offset holds, and overwrites the rest (#3227).
            lead = start
            for (first, end, _) in buf.extent if wireshark else ():
                if first > FO:
                    break
                lead = min(max(lead, end), stop)
            if held:
                bisect.insort(buf.extent, span)

        # put header into header buffer, once the fragment is known to be kept,
        # and under PCAPKIT_MIMIC=wireshark only if no offset-zero one came first
        if not FO and not fresh and not (wireshark and buf.header):
            buf.__update__(header=header)

        # :rfc:`791` is explicit that an overlapping fragment's data "will use
        # the more recently arrived copy in the data buffer" -- the opposite of
        # TCP's first-write-wins (:rfc:`9293#section-3.10`) -- so the arriving
        # payload always overwrites here, unless PCAPKIT_MIMIC=wireshark keeps
        # the octets before ``lead``; ``conflicts`` above is what records that
        # it *disagreed* with what it overwrote, which RFC 791 leaves unrecorded.
        buf.datagram[lead:stop] = payload[lead - start:]

        # A partial last block counts as received only while its fragment ends the
        # datagram, so once a fragment with MF clear moves the end, the block the
        # old end fell in is a hole again, unless a fragment held it whole (#3287).
        # Each move clears the one such block, so no other can be stale.
        if 0 <= buf.TDL != tdl and buf.TDL % 8:
            block = buf.TDL // 8
            base = buf.TDL - buf.TDL % 8
            if block < len(buf.RCVBT) and not any(first <= base and end >= base + 8
                                                  for (first, end, _) in buf.extent):
                buf.RCVBT[block] = 0

        # Set RCVBT bits (in 8 octets) for the blocks this fragment actually
        # filled. Only the final fragment, held in full and ending where the
        # datagram does, marks a partial last block: the octets after its end
        # are past the datagram's. Every other partial last block is left
        # clear, as a hole --
        #
        # * a truncated fragment's, since the octets after the cut are missing.
        #   That includes one clipped at the data buffer's largest length, whose
        #   octets past it cannot be held, so it counts as cut there (#1566).
        # * a non-final fragment's. :rfc:`791#section-3.2` and
        #   :rfc:`8200#section-4.5` make every fragment but the last carry a
        #   multiple of 8 octets, so one that ends mid-block was cut or is
        #   malformed, and nobody sent the rest of its block. Marking it would
        #   complete the datagram with zeros in their place. This is the only
        #   way a cut shows when the length is not declared: under Total
        #   Length 0, and on IPv6, whose adapters derive it from the captured
        #   payload (#1567).
        start = FO // 8
        if held == length and not MF and FO + held == tdl:
            stop = (FO + held + 7) // 8
        else:
            stop = (FO + held) // 8
        stop = min(stop, (limit + 7) // 8)
        if stop > start:
            # NOTE: ``RCVBT`` already reaches ``stop`` unless the fragment holds
            # nothing and its offset is off the 8-octet grid.
            buf.RCVBT.extend(bytes(max(stop - len(buf.RCVBT), 0)))
            buf.RCVBT[start:stop] = b'\x01' * (stop - start)

        # get total data length (header excludes); it stays ``-1`` until the
        # fragment with MF clear has arrived, and ``0`` is a valid length
        buf.__update__(TDL=tdl)

        # an isolated datagram has no buffer to wait in, so it is submitted
        # whether or not it is complete
        if isolated:
            self._release(buf, bufid=BUFID)
        # ``_defrag_ip_pkt`` completes a datagram only at a fragment with MF clear,
        # and with the octets it joined; one longer than its length field can
        # declare stays incomplete, as unset (#1585, #3306)
        elif scapy and not self.__discard_overlap__:
            if chained is not None and len(chained) <= self._data_limit(buf):
                buf.datagram[:] = chained
                buf.__update__(TDL=len(chained))
                self._release(self._buffer.pop(BUFID), bufid=BUFID, checked=True)
        # when datagram is reassembled in whole
        elif self._is_complete(buf):
            self._release(self._buffer.pop(BUFID), bufid=BUFID, checked=True)

    def submit(self, buf: 'Buffer[_AT]', *, bufid: 'tuple[_AT, _AT, int, TransType]',  # type: ignore[override] # pylint: disable=arguments-differ
               checked: 'bool' = False, expired: 'bool' = False,
               overlap: 'bool' = False, store: 'bool' = False) -> 'list[Datagram[_AT]]':
        """Submit reassembled payload.

        Arguments:
            buf: buffer dict of reassembled packets
            bufid: buffer identifier
            checked: buffer consistency checked flag
            expired: whether this buffer is being submitted because
                :meth:`~pcapkit.foundation.reassembly.reassembly.Reassembly.expire`
                abandoned it under the reassembly timeout, which is what
                separates
                :attr:`Completion.TIMEOUT <pcapkit.foundation.reassembly.data.Completion.TIMEOUT>`
                from
                :attr:`Completion.PARTIAL <pcapkit.foundation.reassembly.data.Completion.PARTIAL>`
            overlap: whether this buffer is being submitted because an
                overlapping fragment abandoned it (:attr:`__discard_overlap__`),
                or a fragment that would end it before octets received for it
                did, or, with :data:`~pcapkit.utilities.config.MIMIC` at
                ``'scapy'``, one with **MF** clear found its fragments leaving
                a gap or an overlap, reported as :attr:`Completion.OVERLAP
                <pcapkit.foundation.reassembly.data.Completion.OVERLAP>`
                and never as complete
            store: whether ``buf`` has left
                :attr:`~pcapkit.foundation.reassembly.reassembly.Reassembly._buffer`
                for good, so its datagrams join
                :attr:`~pcapkit.foundation.reassembly.reassembly.Reassembly._dtgram`
                before the callbacks run, and one that raises cannot lose them

        Returns:
            Reassembled packets. Where the payload is one contiguous run, its
            ``packet`` is the parse
            :func:`~pcapkit.foundation.analysis.ip.ip_datagram` runs, by this
            reassembly's own
            :attr:`protocol <pcapkit.foundation.reassembly.reassembly.Reassembly.protocol>`,
            deferred to its first read.

        .. versionchanged:: 1.7.0

           ``timeout`` is renamed ``expired``, with no alias (:issue:`2839`).

        """
        TDL = buf.TDL
        RCVBT = buf.RCVBT
        index = buf.index
        header = buf.header
        datagram = buf.datagram
        conflict = tuple(buf.conflict)

        # the data buffer stops at the furthest octet its fragments reach, so the
        # hole after it, up to the total data length and as far as the buffer
        # could grow, is zero-filled here -- in a copy, as ``fetch`` submits
        # buffers still held
        fill = min(TDL, IP_MAX_LENGTH) - len(datagram)
        if fill > 0:
            datagram = datagram + bytes(fill)

        flag = not overlap and (checked or self._is_complete(buf))
        ret = []  # type: list[Datagram[_AT]]

        # How completely this datagram came out, and why it stopped. Derived once,
        # so the two branches below cannot disagree about it.
        completion = Completion.COMPLETE if flag else (
            Completion.OVERLAP if overlap else Completion.TIMEOUT if expired else Completion.PARTIAL
        )

        # if datagram is incomplete
        if not flag and self._flag_s:
            data = []  # type: list[bytes]
            byte = bytearray()
            # extract received payload; a run never extends past the total
            # data length once it is known
            limit = TDL if TDL >= 0 else len(datagram)
            for (bctr, bit) in enumerate(RCVBT):
                if bit:     # received bit
                    this = bctr * 8
                    that = min(this + 8, limit)
                    byte += datagram[this:that]
                else:       # missing bit
                    if byte:    # strip empty payload
                        data.append(bytes(byte))
                    byte = bytearray()
            # the last run may reach the end of the bit table
            if byte:
                data.append(bytes(byte))
            # Report it even with no run received, its payload ``()``, as
            # ``strict=False`` reports it with an empty payload: ``index``
            # still says which frames were its fragments (#1566).
            packet = Datagram(
                completed=completion,
                id=DatagramID(
                    src=bufid[0],
                    dst=bufid[1],
                    id=bufid[2],
                    proto=bufid[3],
                ),
                index=tuple(index),
                header=header,
                payload=tuple(data),
                packet=None,
                conflict=conflict,
            )
            ret.append(packet)
        # if datagram is reassembled in whole -- or if it is not, and ``strict``
        # asked for one contiguous payload rather than the received runs
        else:
            # ``TDL`` is the datagram's total length, and it is only known once the
            # fragment with **MF** clear has arrived -- until then it is still its
            # initial ``-1``. Which case this is decides how much of the buffer
            # there is to report.
            if TDL >= 0:
                # The length is known. Report it, holes and all: the gaps read as
                # zeros, exactly as they do in the TCP reassembler's loose mode.
                # This is the reason ``strict=False`` exists -- a caller who
                # wants the gaps *marked* rather than
                # zero-filled uses ``strict=True`` and gets the runs. A truncated
                # fragment's partial last block is not marked received, but the
                # octets it did write are real and are reported here as they are.
                stop = TDL
            else:
                # The length is not known, so the buffer's end is not the
                # datagram's, and reporting the whole buffer would pass its
                # zero-filled holes off as data.
                #
                # Reporting nothing at all would be the other extreme, and it
                # discards data that really did arrive. So report the **contiguous
                # prefix**: every octet from offset zero up to the first hole. That
                # is the longest run whose extent is known without knowing the
                # total length, it is all genuinely received, and it is the part a
                # caller asking for one contiguous payload can actually use --
                # a parser reading a payload from its start cannot use a run that
                # begins after an unmeasured gap anyway. Anything past the first
                # hole is still reported by ``strict=True``, which lists the runs
                # precisely because their offsets cannot be conveyed in a blob.
                #
                # ``RCVBT`` records receipt in 8-octet units, so the prefix ends at
                # the first clear bit -- which leaves out a truncated fragment's
                # partial last block, octets that the known-length case above
                # does report.
                received = 0
                for bit in RCVBT:
                    if not bit:
                        break
                    received += 1
                stop = received * 8
            payload = bytes(datagram[:stop])
            packet = Datagram(
                completed=completion,
                id=DatagramID(
                    src=bufid[0],
                    dst=bufid[1],
                    id=bufid[2],
                    proto=bufid[3],
                ),
                index=tuple(index),
                header=header,
                payload=payload,
                # NOTE: ``analyze`` is a second full parse of the payload, so ``Deferred``
                # postpones it to the first read of ``Datagram.packet``.
                packet=Deferred(partial(_analyze_payload, self.protocol,
                                        packet={'src': bufid[0], 'dst': bufid[1]},
                                        **self._parse_keywords),
                                bufid[3], payload),
                conflict=conflict,
            )
            ret.append(packet)

        return self._notify(ret, store=store)

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _rectify_header(self, header: 'bytes', proto: 'TransType') -> 'bytes':  # pylint: disable=unused-argument
        """Adapt a fragment's header into the reassembled datagram's header.

        The base implementation returns ``header`` unchanged, which is what IPv4
        wants: an IPv4 fragment's header needs nothing removed to describe the
        datagram it belongs to. IPv6 overrides this, because
        :rfc:`8200#section-4.5` drops the Fragment header from the reassembled
        packet and hands its Next Header field to the header before it.

        Args:
            header: Raw header octets of the fragment at fragment offset zero.
            proto: Payload protocol type, i.e. ``bufid[3]``.

        Returns:
            Header octets to keep for the reassembled datagram.

        """
        return header

    def _header_overhead(self, length: 'int') -> 'int':
        """Count the header octets that a datagram's length field includes.

        The base implementation counts them all, which is what IPv4 wants: its
        Total Length is the header's length plus the data's
        (:rfc:`791#section-3.1`). IPv6 overrides this, because its Payload
        Length leaves out the fixed header (:rfc:`8200#section-3`).

        Args:
            length: Length of the datagram's header.

        Returns:
            How many of those octets the length field counts.

        """
        return length

    def _cut_short(self, info: 'Packet[_AT]') -> 'bool':
        """Tell whether the capture holds fewer of a fragment's octets than its header declares.

        The base implementation measures the payload against the Total Length
        less the header, which is what IPv4 wants (:rfc:`791#section-3.1`). A
        Total Length of 0 declares nothing (:issue:`1555`), so no cut shows
        there. IPv6 overrides this, because its adapters derive ``tl`` from the
        octets captured, leaving the Payload Length to declare the fragment's.

        Args:
            info: :term:`info` record of the fragment.

        Returns:
            Whether the capture cut the fragment short, which
            :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` leaves
            out of reassembly, as Wireshark's ``dissect_ip_v4`` and
            ``ipv6_reassemble_do`` do (:issue:`3288`).

        """
        return len(info.payload) < info.tl - info.ihl

    def _carries_no_data(self, info: 'Packet[_AT]') -> 'bool':
        """Tell whether a fragment carries no octet of data.

        The base implementation finds a Total Length equal to the header length,
        which is what IPv4 wants (:rfc:`791#section-3.1`). A Total Length of 0
        declares nothing (:issue:`1555`), so there the data is the octets
        captured. One below the header length is :meth:`_below_header`'s, as
        ``dissect_ip_v4`` returns at it before this check. IPv6 overrides this,
        as for :meth:`_cut_short`.

        Args:
            info: :term:`info` record of the fragment.

        Returns:
            Whether the fragment carries no data, which
            :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` leaves
            out of reassembly, as Wireshark's ``dissect_ip_v4`` and
            ``dissect_fraghdr`` do (:issue:`3356`).

        """
        if info.tl:
            return info.tl == info.ihl
        return not info.payload

    def _below_header(self, info: 'Packet[_AT]') -> 'bool':
        """Tell whether a fragment's Total Length is less than its header length.

        Such a length declares no data, as IPv4's Total Length counts the header
        and the data (:rfc:`791#section-3.1`). A Total Length of 0 declares
        nothing instead (:issue:`1555`), so it does not count. IPv6's adapters
        derive ``tl`` from the octets captured, so it never holds there.

        Args:
            info: :term:`info` record of the fragment.

        Returns:
            Whether the fragment's Total Length is not 0 but less than its
            header length, which leaves it out of reassembly unless
            :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'``, as
            Wireshark's ``dissect_ip_v4`` leaves it out (:issue:`3353`).

        """
        return 0 < info.tl < info.ihl

    def _is_complete(self, buf: 'Buffer[_AT]') -> 'bool':
        """Tell whether a buffer holds its whole datagram.

        Arguments:
            buf: buffer to check

        Returns:
            Whether the total data length is known, the datagram is no longer
            than it may be, and every 8-octet block up to it is marked
            received.

        A datagram is no longer than
        :data:`~pcapkit.corekit.const.ip_header.IP_MAX_LENGTH` with its header, as
        :meth:`_header_overhead` counts it: IPv4's Total Length counts the
        whole header, and IPv6's Payload Length every header but the fixed one.
        A longer datagram cannot be declared, so it is never complete, and
        Linux's ``ip_frag_reasm`` and ``ip6_frag_reasm`` reject it too
        (:issue:`1585`). A fragment with Total Length 0 declares no length, so
        a buffer it has grown past that bounds the datagram by its own length
        alone (:issue:`1555`). Checking ``RCVBT`` does not show either bound:
        slicing it past its end stops silently, so the blocks past the buffer
        would read as received (:issue:`1566`). ``RCVBT`` grows only to the last
        block a fragment reached, so a block past its end is a hole.

        """
        TDL = buf.TDL
        blocks = (TDL + 7) // 8
        return 0 <= TDL <= self._data_limit(buf) and len(buf.RCVBT) >= blocks and all(buf.RCVBT[:blocks])

    def _data_limit(self, buf: 'Buffer[_AT]') -> 'int':
        """Measure the longest data a buffer's datagram may have and be complete.

        Arguments:
            buf: buffer to measure

        Returns:
            :data:`~pcapkit.corekit.const.ip_header.IP_MAX_LENGTH` less the
            header octets :meth:`_header_overhead` counts, or the data buffer's
            own length once a fragment with Total Length 0 has grown it past
            that (:issue:`1555`). See :meth:`_is_complete`.

        """
        if len(buf.datagram) > IP_MAX_LENGTH:
            return len(buf.datagram)
        return IP_MAX_LENGTH - self._header_overhead(len(buf.header))

    @staticmethod
    def _detect_conflicts(rcvbt: 'bytearray', tdl: 'int', datagram: 'bytearray', payload: 'bytearray',
                           start: 'int', stop: 'int') -> 'list[tuple[int, int]]':
        """Find where an arriving fragment disagrees with already-received bytes.

        Arguments:
            rcvbt: this buffer's :attr:`~pcapkit.foundation.reassembly.ip.data.Buffer.RCVBT`
                as it stood *before* the arriving fragment's own bits are set,
                i.e. what earlier fragments had already claimed, in 8-octet
                blocks.
            tdl: this buffer's :attr:`~pcapkit.foundation.reassembly.ip.data.Buffer.TDL`
                as it stood *before* the arriving fragment's own update --
                ``-1`` while the final fragment (``MF=0``) has not yet
                arrived.
            datagram: this buffer's data buffer, read *before* the arriving
                fragment's payload is written into it.
            payload: the arriving fragment's payload.
            start: absolute octet offset of ``payload[0]`` in ``datagram``,
                i.e. this fragment's ``FO``.
            stop: absolute octet offset one past ``payload[-1]``, i.e.
                ``start + len(payload)``.

        Returns:
            ``(first, last)`` absolute octet ranges, inclusive, where
            ``datagram`` and ``payload`` disagree over octets this buffer had
            already genuinely received.

        :rfc:`791` marks receipt in 8-octet blocks (``RCVBT``), coarser than
        the octet granularity a conflict needs, so an octet is compared only if
        its block is marked. A fragment's ``FO`` is *always* a multiple of 8 --
        it is wire-encoded in 8-octet units -- and the ``RCVBT`` update in
        :meth:`reassembly` marks the blocks a fragment fills whole. Only the
        final fragment, held in full, also marks its partial last block, across
        its full 8 octets even though only the octets up to ``tdl`` were ever
        actually written, the rest still being ``datagram``'s zero-fill.

        So once ``tdl`` is known, an octet at or past it is excluded here
        regardless of its block's bit -- comparing it would manufacture a
        conflict against a byte nothing ever really sent, over a distinction
        :meth:`~pcapkit.foundation.reassembly.ip.reassembly.IP.submit` does not need
        anyway, since it never reports a payload past ``tdl``. Before ``tdl``
        is known (``tdl < 0``), every set ``rcvbt`` bit came from a non-final
        fragment's whole block and is exact on its own, with nothing to clip.

        Any other partial last block -- a non-final, truncated or clipped
        fragment's -- is written but left clear (:issue:`1567`), so its octets
        are deliberately not compared: a later fragment that overwrites them
        records no conflict, whether or not it agrees (:issue:`1585`). Telling
        which octets of a clear block were written would take receipt state per
        octet, which ``RCVBT`` does not keep. Linux never compares a non-final
        fragment's partial block either: it trims an IPv4 one to a multiple of
        8 (``ip_frag_queue``) and drops an IPv6 one (``ip6_frag_queue``).

        """
        conflicts = []  # type: list[tuple[int, int]]
        length = stop - start
        index = 0
        while index < length:
            pos = start + index
            if not (rcvbt[pos // 8] and (tdl < 0 or pos < tdl)):
                index += 1
                continue
            if datagram[pos] == payload[index]:
                index += 1
                continue
            run_stop = index + 1
            while run_stop < length:
                pos = start + run_stop
                if not (rcvbt[pos // 8] and (tdl < 0 or pos < tdl)):
                    break
                if datagram[pos] == payload[run_stop]:
                    break
                run_stop += 1
            conflicts.append((start + index, start + run_stop - 1))
            index = run_stop
        return conflicts

    @staticmethod
    def _find_overlap(extent: 'list[tuple[int, int, bool]]', start: 'int',
                      stop: 'int') -> 'Optional[tuple[int, int, bool]]':
        """Find a merged fragment that an arriving one overlaps.

        Arguments:
            extent: this buffer's
                :attr:`~pcapkit.foundation.reassembly.ip.data.Buffer.extent`,
                sorted and pairwise disjoint.
            start: the arriving fragment's first octet, i.e. its ``FO``.
            stop: one past the arriving fragment's last octet.

        Returns:
            The extent of a merged fragment sharing an octet with the arriving
            one, or :data:`None` if none does.

        Since the extents are disjoint, only the last one starting at or before
        ``start`` and the first one starting after it can reach the arriving
        fragment.

        """
        if stop <= start:
            return None
        after = bisect.bisect_right(extent, (start, sys.maxsize, True))
        if after and extent[after - 1][1] > start:
            return extent[after - 1]
        if after < len(extent) and extent[after][0] < stop:
            return extent[after]
        return None

    @staticmethod
    def _find_dropped(extent: 'list[tuple[int, int, bool]]', span: 'tuple[int, int, bool]', tdl: 'int', *,
                      moved: 'bool') -> 'Optional[tuple[int, int]]':
        """Find the received octets an arriving fragment leaves past its datagram's end.

        Arguments:
            extent: this buffer's
                :attr:`~pcapkit.foundation.reassembly.ip.data.Buffer.extent`,
                as every earlier fragment left it.
            span: the arriving fragment's extent, in the same form.
            tdl: the total data length once the arriving fragment is merged,
                ``-1`` while still unknown.
            moved: whether the arriving fragment set or changed ``tdl``, so that
                octets merged earlier may now lie past it.

        Returns:
            The first and last of those octets, inclusive, or :data:`None` if
            there are none. They are an earlier fragment's past a ``tdl`` the
            arriving one moved, and the arriving one's own past ``tdl``
            (:issue:`3275`).

        """
        if tdl < 0:
            return None
        past = [(max(first, tdl), stop) for (first, stop, _) in extent if stop > tdl] if moved else []
        if span[1] > tdl:
            past.append((max(span[0], tdl), span[1]))
        if not past:
            return None
        return min(first for (first, _) in past), max(stop for (_, stop) in past) - 1

    @staticmethod
    def _line_up(fragment: 'list[tuple[int, int, bytes]]') -> 'Optional[bytes]':
        """Join a buffer's fragments as Scapy's ``_defrag_ip_pkt`` does.

        Arguments:
            fragment: this buffer's
                :attr:`~pcapkit.foundation.reassembly.ip.data.Buffer.fragment`,
                the arriving fragment included.

        Returns:
            The octets the fragments hold, joined in order of offset, the
            earliest-arrived first among equal ones, or :data:`None` if one
            does not start where the lengths declared before it end. On such a
            gap or overlap, ``_defrag_iter_and_check_offsets``
            (:file:`scapy/layers/inet.py`) raises ``BadFragments``
            (:issue:`3306`).

        """
        offset = 0
        joined = []  # type: list[bytes]
        for (first, length, octets) in sorted(fragment, key=lambda item: item[0]):
            if first != offset:
                return None
            offset += length
            joined.append(octets)
        return b''.join(joined)
