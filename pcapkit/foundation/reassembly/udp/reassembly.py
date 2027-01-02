# -*- coding: utf-8 -*-
"""UDP FRAG Reassembly
=========================

.. module:: pcapkit.foundation.reassembly.udp.reassembly

:mod:`pcapkit.foundation.reassembly.udp.reassembly` contains
:class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP` only, which reconstructs
the original UDP datagram from the fragments its FRAG options carry
(:rfc:`9868#section-11.4`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING, Generic

from pcapkit.corekit.const.ip_header import IP_MAX_LENGTH
from pcapkit.foundation.analysis.udp import _analyze_datagram
from pcapkit.foundation.reassembly.data import Completion, Deferred
from pcapkit.foundation.reassembly.mimic import MIMIC_RULES
from pcapkit.foundation.reassembly.reassembly import ReassemblyBase
from pcapkit.foundation.reassembly.udp.data import (_AT, Buffer, BufferID, Datagram, DatagramID,
                                                    Packet)
from pcapkit.protocols.transport.udp.protocol import UDP as UDP_Protocol
from pcapkit.utilities.conformance import Verdict, engine_verdict

if TYPE_CHECKING:
    from typing import Optional, Type

__all__ = ['UDP']


class UDP(ReassemblyBase[Packet[_AT], Datagram[_AT], BufferID, Buffer],  # pylint: disable=abstract-method
          Generic[_AT]):
    """Reassembly for UDP datagrams fragmented by FRAG options.

    Args:
        strict: if :data:`True`, report a datagram that is not completely
            reassembled as the tuple of its received runs; otherwise as one
            contiguous payload, its holes zero-filled once the terminal
            fragment has come, and up to its first hole before
        store: if store reassembled datagram in memory, i.e.,
            :attr:`self._dtgram <pcapkit.foundation.reassembly.reassembly.Reassembly._dtgram>`
            (if not, datagram will be discarded after callback)
        timeout: reassembly timeout in seconds, on the capture's own clock;
            :data:`None` selects :attr:`__timeout__`

    Note:
        A buffer is keyed by the addresses, the ports and the Identification
        (:rfc:`9868#section-11.4`). A fragment's data goes at its Frag. Offset
        in the original datagram after its header, and a terminal fragment,
        whose FRAG carries the RDOS, ends it. The RFC conflicts on that offset's
        base: it measures Frag. Offset from the start of the original header,
        as its Figure 12 draws, yet gives a single fragment an offset of zero.
        :mod:`pcapkit` follows the latter, as ruled on :issue:`4438`: offset
        zero is the first octet after the header, as the UDP option reader
        has it, while the RDOS still counts from the header.

        A fragment that overlaps another, other than as its exact duplicate,
        abandons the datagram, as the RFC has a receiver discard it; a
        non-terminal fragment and a terminal one are never duplicates, as
        their FRAG lengths differ. By :mod:`pcapkit`'s choice, so does a
        fragment ending past where a terminal fragment ended the datagram, a
        second terminal fragment, and one whose RDOS falls outside the
        reassembled datagram, below its header's 8 octets or past its end. That
        last one, arriving first for its datagram, is dropped instead, since
        there is nothing yet to abandon; IP reassembly never abandons a fresh
        buffer either.
        An exact duplicate is dropped, and an empty fragment, which carries no
        data, overlaps none. A stand-alone fragment, terminal at offset zero,
        is a datagram of its own.

        The :class:`~pcapkit.foundation.extraction.Extractor` feeds it through
        :func:`pcapkit.toolkit.pcap.udp_reassembly` and
        :func:`pcapkit.toolkit.pcapng.udp_reassembly`, and
        :func:`~pcapkit.foundation.analysis.udp.udp_datagram` parses the
        datagram it rebuilds, as
        :attr:`~pcapkit.foundation.reassembly.udp.data.Datagram.packet` holds,
        by the ``analyze_datagram`` of :attr:`__protocol_type__`. With
        :data:`~pcapkit.utilities.config.MIMIC` set, every fragment is ignored,
        as no engine reassembles FRAG (:ref:`mimic-mode-udp`).

    Example:
        >>> from pcapkit.foundation.reassembly.udp.reassembly import UDP
        # Initialise instance:
        >>> udp_reassembly = UDP()
        # Call reassembly:
        >>> udp_reassembly(packet_dict)
        # Fetch result:
        >>> result = udp_reassembly.datagram

    """
    if TYPE_CHECKING:
        protocol: Type[UDP_Protocol]

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Protocol name of current reassembly object.
    __protocol_name__ = 'UDP'
    #: Protocol of current reassembly object, whose ``analyze_datagram`` parses
    #: a reassembled datagram, as :meth:`UDP.analyze_datagram
    #: <pcapkit.protocols.transport.udp.protocol.UDP.analyze_datagram>` does.
    __protocol_type__ = UDP_Protocol

    #: float: Default reassembly timeout, in seconds, on the capture's clock:
    #: the 2 minutes :rfc:`9868#section-11.4` says it should not exceed.
    #: The ``expiry`` site of :mod:`pcapkit.foundation.reassembly.mimic` may
    #: make it :data:`math.inf`, as for every reassembly.
    __timeout__ = 120.0

    ##########################################################################
    # Methods.
    ##########################################################################

    def reassembly(self, info: Packet[_AT]) -> None:
        """Reassembly procedure.

        Arguments:
            info: :term:`info` record of packets to be reassembled

        """
        # clear cache
        self._flag_n = False
        self.__cached__.clear()

        if engine_verdict(MIMIC_RULES.udp_fragment) == Verdict.IGNORE:
            return

        BUFID = info.bufid  # Buffer Identifier
        buf = self._buffer.get(BUFID)
        if buf is None:
            buf = Buffer(ind=[], parts={}, rdos=None, end=-1, tail=-1, timestamp=info.timestamp)

        start, stop = info.offset, info.offset + len(info.payload)
        # NOTE: RFC 9868 lets a receiver drop an exact duplicate rather than discard the datagram for it; a
        # non-terminal fragment duplicates no terminal one, as their FRAG lengths differ (#4438).
        if info.rdos is None:
            duplicate = buf.parts.get(start) == info.payload and buf.tail != start
        else:
            held = (buf.parts.get(start, b''), buf.tail, buf.rdos, buf.end)
            duplicate = held == (info.payload, start, info.rdos, stop)
        if duplicate:
            buf.ind.append(info.num)
            return
        if self._conflicts(buf, info, start, stop):
            # NOTE: only an RDOS outside its datagram conflicts with a fresh buffer, which holds no frame to
            # report, so that fragment is dropped, as IP reassembly never abandons a fresh buffer (#4438).
            if self._buffer.pop(BUFID, None) is not None:
                self._notify([self._datagram_from_buffer(buf, BUFID, Completion.OVERLAP)], store=True)
            return

        self._buffer.setdefault(BUFID, buf)
        buf.ind.append(info.num)
        if info.payload:
            buf.parts[start] = info.payload
        if info.rdos is not None:
            buf.__update__(rdos=info.rdos, end=stop, tail=start)
        if buf.end < 0 or sum(map(len, buf.parts.values())) != buf.end:
            return
        self._buffer.pop(BUFID)
        self._notify([self._datagram_from_buffer(buf, BUFID, Completion.COMPLETE)], store=True)

    def submit(self, buf: Buffer, *, bufid: BufferID, expired: bool = False, store: bool = False) -> list[Datagram[_AT]]:  # type: ignore[override] # pylint: disable=arguments-differ,line-too-long
        """Submit reassembled payload.

        Arguments:
            buf: buffer dict of reassembled packets
            bufid: buffer identifier
            expired: whether this buffer is being submitted because
                :meth:`~pcapkit.foundation.reassembly.reassembly.Reassembly.expire`
                abandoned it under the reassembly timeout
            store: whether ``buf`` has left
                :attr:`~pcapkit.foundation.reassembly.reassembly.Reassembly._buffer`
                for good, so its datagram joins
                :attr:`~pcapkit.foundation.reassembly.reassembly.Reassembly._dtgram`
                before the callbacks run, and one that raises cannot lose it

        Returns:
            The datagram ``buf`` holds, reported
            :attr:`~pcapkit.foundation.reassembly.data.Completion.TIMEOUT` or
            :attr:`~pcapkit.foundation.reassembly.data.Completion.PARTIAL`, since
            a datagram is reported as it completes.

        """
        completion = Completion.TIMEOUT if expired else Completion.PARTIAL
        return self._notify([self._datagram_from_buffer(buf, bufid, completion)], store=store)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @staticmethod
    def _conflicts(buf: Buffer, info: Packet[_AT], start: int, stop: int) -> bool:
        """Whether a fragment does not fit the others of its datagram.

        Arguments:
            buf: buffer the fragment is to join
            info: the fragment
            start: where its data starts, its Frag. Offset
            stop: where its data ends

        Returns:
            :data:`True` if its data overlaps another fragment's, which
            :rfc:`9868#section-11.4` abandons the datagram for, or it ends past
            where a terminal fragment ended the datagram, or is terminal and
            either follows another terminal one, ends the datagram before octets
            held, or carries an RDOS outside the datagram it ends.

        """
        if start < stop and any(first < stop and start < first + len(data) for (first, data) in buf.parts.items()):
            return True
        if info.rdos is None:
            return 0 <= buf.end < stop
        furthest = max((first + len(data) for (first, data) in buf.parts.items()), default=0)
        return buf.tail >= 0 or furthest > stop or not 8 <= info.rdos <= 8 + stop

    def _datagram_from_buffer(self, buf: Buffer, bufid: BufferID,
                              completion: Completion) -> Datagram[_AT]:
        """Build a :class:`~pcapkit.foundation.reassembly.udp.data.Datagram`
        from a :class:`~pcapkit.foundation.reassembly.udp.data.Buffer`.

        Arguments:
            buf: buffer to report
            bufid: buffer identifier it was held under
            completion: how completely it was reassembled

        Returns:
            The reassembled (or partially reassembled) datagram. Its header is
            the original's, the ports with the RDOS as its Length, or the
            octets reassembled where no terminal fragment came, and a zero
            checksum (:rfc:`9868#section-11.4`). Its ``packet`` is the parse
            :func:`~pcapkit.foundation.analysis.udp.udp_datagram` runs, by this
            reassembly's own
            :attr:`protocol <pcapkit.foundation.reassembly.reassembly.Reassembly.protocol>`,
            deferred to its first read, for a contiguous payload, and
            :data:`None` for the tuple of runs ``strict=True`` reports.

        """
        runs = []  # type: list[tuple[int, bytes]]
        for first in sorted(buf.parts):
            if runs and runs[-1][0] + len(runs[-1][1]) == first:
                runs[-1] = (runs[-1][0], runs[-1][1] + buf.parts[first])
            else:
                runs.append((first, buf.parts[first]))

        if completion or not self._flag_s:
            if buf.end >= 0:
                filled = bytearray(buf.end)
                for (first, data) in buf.parts.items():
                    filled[first:first + len(data)] = data
                octets = bytes(filled)
            else:
                octets = runs[0][1] if runs and runs[0][0] == 0 else b''
            payload = octets  # type: bytes | tuple[bytes, ...]
        else:
            payload = tuple(run[1] for run in runs)

        length = buf.rdos if buf.rdos is not None else 8 + sum(map(len, buf.parts.values()))
        # NOTE: a Length its 16 bits cannot hold is a jumbogram's zero (RFC 2675 section 4).
        length = length if length <= IP_MAX_LENGTH else 0
        header = b''.join(value.to_bytes(2, 'big') for value in (bufid[1], bufid[3], length, 0))
        packet = None  # type: Optional[Deferred[bytes]]
        if isinstance(payload, bytes):
            packet = Deferred(partial(_analyze_datagram, self.protocol, **self._parse_keywords), header, payload)

        return Datagram(
            completed=completion,
            id=DatagramID(
                src=bufid[0],
                sport=bufid[1],
                dst=bufid[2],
                dport=bufid[3],
                id=bufid[4],
            ),
            index=tuple(sorted(set(buf.ind))),
            header=header,
            payload=payload,
            packet=packet,
        )
