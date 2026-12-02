# -*- coding: utf-8 -*-
"""data models for IP reassembly

.. versionremoved:: 1.7.0

   ``pcapkit.foundation.reassembly.data.ip``, with no alias: the module moved here
   (:issue:`2882`).

"""

from typing import TYPE_CHECKING, Generic, TypeVar

from pcapkit.corekit.infoclass import Info, info_final
from pcapkit.corekit.packet import DeferredPacket
from pcapkit.foundation.reassembly.data import Completion, Deferred
from pcapkit.utilities.compat import Tuple

__all__ = [
    'Packet', 'DatagramID', 'Datagram', 'Buffer', 'BufferID',
]

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Any, Callable, Optional

    from typing_extensions import TypeAlias

    from pcapkit.const.reg.transtype import TransType
    from pcapkit.protocols.protocol import ProtocolBase

_AT = TypeVar('_AT', 'IPv4Address', 'IPv6Address')

#: Buffer ID.
BufferID: 'TypeAlias' = Tuple[_AT, _AT, int, 'TransType']


@info_final
class Packet(Info, Generic[_AT]):
    """Data model for :term:`IPv4 <reasm.ipv4.packet>` and/or
    :term:`IPv6 <reasm.ipv6.packet>` packet representation."""

    #: Buffer ID.
    bufid: 'BufferID'
    #: Original packet range number.
    num: 'int'
    #: Fragment offset.
    fo: 'int'
    #: Internet header length.
    ihl: 'int'
    #: More fragments flag.
    mf: 'bool'
    #: Total length, header included.
    tl: 'int'
    #: Raw :obj:`bytes` type header.
    header: 'bytes'
    #: Raw :obj:`bytearray` type payload.
    payload: 'bytearray'
    #: Capture timestamp of the fragment, in seconds since the Unix epoch. This
    #: is the *capture's* clock, not the host's: it is what drives the :rfc:`1122#section-3.3.2`
    #: and :rfc:`8200#section-4.5` reassembly timeout, since an offline parser
    #: replaying a file has no other notion of time passing.
    timestamp: 'float'

    if TYPE_CHECKING:
        def __init__(self, bufid: 'tuple[_AT, _AT, int, TransType]', num: 'int', fo: 'int', ihl: 'int', mf: 'bool', tl: 'int', header: 'bytes', payload: 'bytearray', timestamp: 'float') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class DatagramID(Info, Generic[_AT]):
    """Data model for :term:`IPv4 <reasm.ipv4.datagram>` and/or
    :term:`IPv6 <reasm.ipv6.datagram>` original packet identifier."""

    #: Source address.
    src: '_AT'
    #: Destination address.
    dst: '_AT'
    #: IP identification.
    id: 'int'
    #: Payload protocol type.
    proto: 'TransType'

    if TYPE_CHECKING:
        def __init__(self, src: '_AT', dst: '_AT', id: 'int', proto: 'TransType') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Datagram(DeferredPacket, Info, Generic[_AT]):
    """Data model for :term:`IPv4 <reasm.ipv4.datagram>` and/or
    :term:`IPv6 <reasm.ipv6.datagram>` reassembled datagram."""

    #: Listing ``packet`` here is what makes :attr:`packet` lazy. :class:`Info`
    #: stores a field whose name is a *builtin* name under a mangled key and maps
    #: it back on the way out, so ``packet`` never lands in :attr:`__dict__`
    #: itself -- which routes reading it through :meth:`__getattr__`, where a
    #: :class:`~pcapkit.foundation.reassembly.data.Deferred` analysis can be
    #: run, while ``dict(datagram)``, :meth:`to_dict` and iteration still report the
    #: field under its own name.
    #: See :class:`~pcapkit.corekit.packet.DeferredPacket`.
    __additional__ = ['packet']
    #: Placeholder class :attr:`packet` may hold, for
    #: :class:`~pcapkit.corekit.packet.DeferredPacket` to resolve. Unsubscripted
    #: even though :class:`~pcapkit.foundation.reassembly.data.Deferred` is
    #: generic: :meth:`DeferredPacket.__analyse__
    #: <pcapkit.corekit.packet.DeferredPacket.__analyse__>` tests a value against
    #: this with :func:`isinstance`, which rejects a parameterized generic with
    #: :exc:`TypeError`.
    __deferred__ = Deferred

    #: How completely the datagram was reassembled, and why reassembly stopped.
    #: Only :attr:`Completion.COMPLETE
    #: <pcapkit.foundation.reassembly.data.Completion.COMPLETE>` is truthy, so
    #: ``if datagram.completed:`` reads as it would for a :obj:`bool`; equality
    #: against :obj:`True` or :obj:`False` does not hold.
    completed: 'Completion'
    #: Original packet identifier.
    id: 'DatagramID[_AT]'
    #: Packet numbers.
    index: 'tuple[int, ...]'
    #: Initial IP header.
    header: 'bytes'
    #: Reassembled IP payload.
    payload: 'bytes | tuple[bytes, ...]'
    #: Parsed IP payload, as :func:`~pcapkit.foundation.analysis.ip.ip_datagram`
    #: returns it given the extraction's stops and context, unless the
    #: reassembly's ``__protocol_type__`` names another protocol, which then
    #: parses it. Analysed on first read, not at
    #: construction time; a :class:`~pcapkit.foundation.reassembly.data.Deferred`
    #: may be passed in its place, and reading this attribute then runs it and
    #: keeps the result.
    packet: 'Optional[ProtocolBase]'
    #: Octet ranges, absolute into the reassembled payload and both
    #: **inclusive** -- the same convention as :attr:`Packet.fo` combined with
    #: its length -- on which two fragments disagreed, i.e. an arriving
    #: fragment overlapped octets already buffered but did not repeat them.
    #: Empty when the datagram never saw a contested octet.
    #:
    #: For IPv4, :rfc:`791` resolves the disagreement itself: "In the case that
    #: two or more fragments contain the same data either identically or
    #: through a partial overlap, this procedure will use the more recently
    #: arrived copy in the data buffer and datagram delivered." So
    #: :attr:`payload` always holds whichever fragment arrived *last* over a
    #: contested range -- the opposite resolution from TCP's first-write-wins
    #: (:rfc:`9293#section-3.10`) -- and this field is what lets a caller tell
    #: a clean datagram from a contested one, since a resolved conflict does
    #: not, on its own, leave a hole for ``completed`` to report. IPv6 instead
    #: abandons the datagram on the overlapping fragment, without writing it
    #: (:rfc:`8200#section-4.5`), so there a conflict comes only with
    #: :attr:`Completion.OVERLAP
    #: <pcapkit.foundation.reassembly.data.Completion.OVERLAP>`. With
    #: :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, neither
    #: version abandons, and :attr:`payload` holds, over a contested range, the
    #: octets of the fragment with the lowest offset, the earliest of equal
    #: ones, as Wireshark's ``fragment_add_work`` copies them (:issue:`3227`).
    #:
    #: :attr:`Buffer.RCVBT <pcapkit.foundation.reassembly.ip.data.Buffer.RCVBT>`
    #: only records receipt in 8-octet blocks, coarser than the octet
    #: granularity a conflict needs, and an octet is compared only if its
    #: block is marked. :attr:`Packet.fo` is *always* a multiple of 8, being
    #: wire-encoded in 8-octet units, and only the final fragment marks a
    #: partial last block, so the only marked block that can be partially real
    #: is the one holding the final fragment's own tail -- and a range reported
    #: here never extends past
    #: :attr:`Buffer.TDL <pcapkit.foundation.reassembly.ip.data.Buffer.TDL>`
    #: for exactly that reason, even though a whole ``RCVBT`` block straddling
    #: it reads as "received". Any other partial last block -- a non-final,
    #: truncated or clipped fragment's -- is left unmarked, so a later fragment
    #: that overwrites its octets records no conflict. See
    #: :meth:`IP._detect_conflicts <pcapkit.foundation.reassembly.ip.reassembly.IP._detect_conflicts>`.
    conflict: 'tuple[tuple[int, int], ...]'

    if TYPE_CHECKING:
        # NOTE: no ``@overload`` pair keyed on ``completed``: under ``strict=False`` an incomplete
        # datagram is reported as ``bytes`` and analysed, so that correlation does not hold.
        def __init__(self, completed: 'Completion', id: 'DatagramID[_AT]', index: 'tuple[int, ...]', header: 'bytes', payload: 'bytes | tuple[bytes, ...]', packet: 'Optional[ProtocolBase | Deferred[TransType]]', conflict: 'tuple[tuple[int, int], ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin

@info_final
class Buffer(Info, Generic[_AT]):
    """Data model for :term:`IPv4 <reasm.ipv4.buffer>` and/or
    :term:`IPv6 <reasm.ipv6.buffer>` reassembly buffer entry.

    .. versionchanged:: 1.10.0

       :attr:`datagram` and :attr:`RCVBT` grow with the fragments the buffer
       holds, rather than being allocated at their largest (:issue:`2957`).
       :attr:`extent` is kept for IPv4 too (:issue:`3227`).

    """

    #: Total data length.
    TDL: 'int'
    #: Fragment received bit table, one entry per 8-octet block. It grows with
    #: :attr:`datagram`, and a block past its end is not received.
    RCVBT: 'bytearray'
    #: Numbers of the packets merged into this buffer.
    index: 'list[int]'
    #: Header buffer.
    header: 'bytes'
    #: Data buffer, holes set to ``b'\x00'``. It grows to hold each fragment,
    #: and the octets past its end are a hole too. It is longer than
    #: :data:`~pcapkit.corekit.const.ip_header.IP_MAX_LENGTH` only once a
    #: fragment with Total Length 0 has grown it past (:issue:`1555`).
    datagram: 'bytearray'
    #: Capture timestamp of the **first-arriving** fragment of this datagram, in
    #: seconds since the Unix epoch. This is the origin of the reassembly timer:
    #: :rfc:`8200#section-4.5` counts its 60 seconds "of the reception of the
    #: first-arriving fragment", so a later fragment does not extend the
    #: deadline and this field is never revised once set.
    timestamp: 'float'
    #: Octet ranges, absolute into :attr:`datagram` and both **inclusive**, on
    #: which an arriving fragment disagreed with bytes already placed there by
    #: an earlier one. Accumulated across every fragment merged into this
    #: buffer, in the order the conflicts were found; carried onto
    #: :attr:`Datagram.conflict <pcapkit.foundation.reassembly.ip.data.Datagram.conflict>`
    #: verbatim when the buffer is submitted.
    conflict: 'list[tuple[int, int]]'
    #: Extent of each fragment merged into this buffer, as ``(start, stop,
    #: mf)``: its first octet, one past its last, and its **MF** (**M**) flag,
    #: sorted by ``start``, an empty one left out. Where an overlapping
    #: fragment abandons the datagram, as for IPv6 (:attr:`IP.__discard_overlap__
    #: <pcapkit.foundation.reassembly.ip.reassembly.IP.__discard_overlap__>`),
    #: ``stop`` ends the length the fragment declares, and the extents never
    #: overlap; otherwise it ends the octets the fragment holds.
    #:
    #: .. versionadded:: 1.6.0
    extent: 'list[tuple[int, int, bool]]'
    #: Each fragment merged into this buffer, in arrival order, as ``(offset,
    #: length, octets)``: its first octet, the data length its header declares,
    #: and the octets of it the capture holds, or every octet after its header
    #: where that length is below zero (:issue:`3353`). Kept only where
    #: :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'`` and an
    #: overlapping fragment does not abandon the datagram, as for IPv4: Scapy's
    #: ``_defrag_ip_pkt`` lines the fragments up by ``length`` and joins their
    #: ``octets`` (:issue:`3306`).
    #:
    #: .. versionadded:: 1.10.0
    fragment: 'list[tuple[int, int, bytes]]'

    if TYPE_CHECKING:
        def __init__(self, TDL: 'int', RCVBT: 'bytearray', index: 'list[int]', header: 'bytes', datagram: 'bytearray', timestamp: 'float', conflict: 'list[tuple[int, int]]', extent: 'list[tuple[int, int, bool]]', fragment: 'list[tuple[int, int, bytes]]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
