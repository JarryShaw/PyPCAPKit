# -*- coding: utf-8 -*-
"""data models for UDP FRAG reassembly

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING, Generic, TypeVar

from pcapkit.corekit.infoclass import Info, info_final
from pcapkit.corekit.packet import DeferredPacket
from pcapkit.foundation.reassembly.data import Deferred

__all__ = [
    'Packet', 'DatagramID', 'Datagram', 'Buffer', 'BufferID',
]

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Optional, TypeAlias

    from pcapkit.foundation.reassembly.data import Completion
    from pcapkit.protocols.protocol import ProtocolBase

_AT = TypeVar('_AT', 'IPv4Address', 'IPv6Address')

#: Buffer ID -- the source address, source port, destination address and
#: destination port of the fragment, with its FRAG option's Identification,
#: which together identify the original datagram (:rfc:`9868#section-11.4`).
BufferID: 'TypeAlias' = tuple[_AT, int, _AT, int, int]


@info_final
class Packet(Info, Generic[_AT]):
    """Data model for :term:`UDP <reasm.udp.packet>` fragment representation,
    one FRAG option's fragment data."""

    #: Buffer ID.
    bufid: 'BufferID'
    #: Original packet range number.
    num: 'int'
    #: Frag. Offset, where the fragment data goes in the original datagram,
    #: after its header.
    offset: 'int'
    #: Reassembled Datagram Option Start (RDOS) of a terminal fragment, whose
    #: FRAG has Length 12; :data:`None` for a non-terminal one.
    rdos: 'Optional[int]'
    #: Fragment data.
    payload: 'bytes'
    #: Capture timestamp of the fragment, in seconds since the Unix epoch,
    #: i.e. the *capture's* clock.
    timestamp: 'float'

    if TYPE_CHECKING:
        def __init__(self, bufid: 'BufferID', num: 'int', offset: 'int', rdos: 'Optional[int]', payload: 'bytes', timestamp: 'float') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class DatagramID(Info, Generic[_AT]):
    """Data model for :term:`UDP <reasm.udp.datagram>` original packet
    identifier."""

    #: Source address.
    src: '_AT'
    #: Source port.
    sport: 'int'
    #: Destination address.
    dst: '_AT'
    #: Destination port.
    dport: 'int'
    #: Identification of the FRAG options.
    id: 'int'

    if TYPE_CHECKING:
        def __init__(self, src: '_AT', sport: 'int', dst: '_AT', dport: 'int', id: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Datagram(DeferredPacket, Info, Generic[_AT]):
    """Data model for :term:`UDP <reasm.udp.datagram>` reassembled datagram."""

    #: Listing ``packet`` here is what makes :attr:`packet` lazy -- see
    #: :class:`~pcapkit.corekit.packet.DeferredPacket`.
    __additional__ = ['packet']
    #: Placeholder class :attr:`packet` may hold, for
    #: :class:`~pcapkit.corekit.packet.DeferredPacket` to resolve.
    __deferred__ = Deferred

    #: How completely the datagram was reassembled, and why reassembly
    #: stopped; see :class:`~pcapkit.foundation.reassembly.data.Completion`.
    completed: 'Completion'
    #: Original packet identifier.
    id: 'DatagramID[_AT]'
    #: Packet numbers of the fragments that built this datagram.
    index: 'tuple[int, ...]'
    #: The original datagram's header. It carries the ports, the RDOS as its
    #: Length (the octets reassembled, before a terminal fragment came) and a
    #: zero checksum, as the original is never sent (:rfc:`9868#section-11.4`).
    header: 'bytes'
    #: The original datagram after its header, its user data and then its
    #: surplus area.
    payload: 'bytes | tuple[bytes, ...]'
    #: The original datagram, parsed by
    #: :func:`~pcapkit.foundation.analysis.udp.udp_datagram` unless the
    #: reassembly's ``__protocol_type__`` names another protocol. Parsed on
    #: first read, and :data:`None` for the tuple of runs ``strict=True``
    #: reports. A :class:`~pcapkit.foundation.reassembly.data.Deferred` may be
    #: passed in its place, and reading this attribute then runs it and keeps
    #: the result.
    packet: 'Optional[ProtocolBase]'

    if TYPE_CHECKING:
        def __init__(self, completed: 'Completion', id: 'DatagramID[_AT]', index: 'tuple[int, ...]', header: 'bytes', payload: 'bytes | tuple[bytes, ...]', packet: 'Optional[ProtocolBase | Deferred[bytes]]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Buffer(Info):
    """Data model for :term:`UDP <reasm.udp.buffer>` buffer entry -- the
    fragments of one original datagram."""

    #: Numbers of the packets merged into this datagram.
    ind: 'list[int]'
    #: Fragment data held, by Frag. Offset; none of them overlap.
    parts: 'dict[int, bytes]'
    #: RDOS of the terminal fragment; :data:`None` until it arrives.
    rdos: 'Optional[int]'
    #: Where the terminal fragment's data ends, the length of the original
    #: datagram after its header; ``-1`` until it arrives.
    end: 'int'
    #: Frag. Offset of the terminal fragment; ``-1`` until it arrives.
    tail: 'int'
    #: Capture timestamp of the first fragment buffered under this buffer ID,
    #: in seconds since the Unix epoch.
    timestamp: 'float'

    if TYPE_CHECKING:
        def __init__(self, ind: 'list[int]', parts: 'dict[int, bytes]', rdos: 'Optional[int]', end: 'int', tail: 'int', timestamp: 'float') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long
