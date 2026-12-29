# -*- coding: utf-8 -*-
"""Shared Context Variables
==============================

.. module:: pcapkit.utilities.contextvars

:mod:`pcapkit.utilities.contextvars` holds the :class:`~contextvars.ContextVar`
objects that more than one :mod:`pcapkit` module sets or reads, so that no module
imports another's private state (:issue:`2616`). A context variable that only its
own module uses stays there. This module imports nothing from :mod:`pcapkit`, so
a module at any layer may import it; see :ref:`utilities-or-corekit`.

.. versionadded:: 1.6.0

"""
import contextvars
import types
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Callable, Literal, Mapping, Optional

__all__ = ['beholding', 'constructing', 'frame_depth', 'frame_length', 'in_fragment', 'rebuilding',
           'replayed_missing', 'scapy_nd_cut_list', 'scapy_nd_list_end', 'scapy_nd_option_reader',
           'scapy_nd_to_length', 'scapy_reads_captured']

#: contextvars.ContextVar[bool]: Whether a layer that raises is discarded by its
#: caller, as :func:`~pcapkit.corekit.decorators.beholder` replaces it and
#: :func:`~pcapkit.toolkit.pypcapfile._default_extension_header` drops it, so
#: that :meth:`Protocol._parse_next_layer
#: <pcapkit.protocols.protocol.Protocol._parse_next_layer>` drops its warnings
#: with it (:issue:`2308`).
beholding = contextvars.ContextVar('pcapkit.utilities.contextvars.beholding', default=False)

#: contextvars.ContextVar[str | None]: How the layer being read was built, for
#: :func:`~pcapkit.utilities.conformance.nonconforming` (:issue:`3235`):
#: ``'fields'`` by :meth:`Protocol.from_fields
#: <pcapkit.protocols.protocol.Protocol.from_fields>` or a call of its class given
#: no file, ``'data'`` by :meth:`Protocol.from_data
#: <pcapkit.protocols.protocol.Protocol.from_data>`, and :data:`None` for a parse,
#: which :meth:`Protocol.__post_init__
#: <pcapkit.protocols.protocol.Protocol.__post_init__>` sets for a layer parsed
#: inside either.
constructing = contextvars.ContextVar(
    'pcapkit.utilities.contextvars.constructing', default=None,
)  # type: contextvars.ContextVar[Optional[Literal['fields', 'data']]]

#: contextvars.ContextVar[int]: How many layers of the frame being dissected
#: come before the next one :meth:`Protocol._parse_next_layer
#: <pcapkit.protocols.protocol.Protocol._parse_next_layer>` parses; see
#: :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`. Zero for a layer parsed on
#: its own, whose header ends with the data (:issue:`2880`).
frame_depth = contextvars.ContextVar('pcapkit.utilities.contextvars.frame_depth', default=0)

#: contextvars.ContextVar[tuple[int, int] | None]: The captured and the original
#: length of the frame being dissected, in octets, as its PCAP record or PCAP-NG
#: packet block states them; :data:`None` outside a frame, and inside the payload
#: of an :class:`~pcapkit.protocols.internet.internet.Internet` layer that
#: bounds it, which neither an IPv4 Total Length of 0 nor
#: :class:`~pcapkit.protocols.internet.ah.protocol.AH` does (:issue:`2689`). A frame
#: the capture cut short holds fewer octets than were on the wire, which a layer
#: stating no length of its own, as :class:`~pcapkit.protocols.link.gre.protocol.GRE`,
#: cannot tell from the octets it is handed (:issue:`2653`).
frame_length = contextvars.ContextVar(
    'pcapkit.utilities.contextvars.frame_length', default=None,
)  # type: contextvars.ContextVar[Optional[tuple[int, int]]]

#: contextvars.ContextVar[bool]: Whether the layer being parsed is the payload of an
#: IP fragment, as :func:`~pcapkit.corekit.checksum.internet.fragment_payload` sets
#: it, so that a checksum covering the whole message, as ICMP's (:issue:`2470`) and
#: SCTP's (:issue:`3949`) do, is not verified over the part a fragment holds.
#:
#: .. versionadded:: 1.13.0
in_fragment = contextvars.ContextVar('pcapkit.utilities.contextvars.in_fragment', default=False)

#: contextvars.ContextVar[bool]: Whether a payload is being rebuilt by
#: :meth:`Protocol._make_payload
#: <pcapkit.protocols.protocol.Protocol._make_payload>`, so that the layer
#: it is rebuilt for parses the same octets again and reports what they carry,
#: which the payload's own parse then does not (:issue:`2711`); see
#: :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`.
rebuilding = contextvars.ContextVar('pcapkit.utilities.contextvars.rebuilding', default=False)

#: contextvars.ContextVar[Mapping[int, int]]: The octets the capture cut off the
#: frame a layer :meth:`Protocol.from_data
#: <pcapkit.protocols.protocol.Protocol.from_data>` rebuilds was read from, by the
#: depth of the layers it parses afresh, as the ``__short_missing__`` their parse
#: recorded through :func:`~pcapkit.corekit.schema.short_read.keep_short_read`
#: gives them, so that those layers count them on the wire as their parse did
#: (:issue:`4101`); empty outside such a rebuild.
#:
#: .. versionadded:: 1.13.0
replayed_missing = contextvars.ContextVar(
    'pcapkit.utilities.contextvars.replayed_missing', default=types.MappingProxyType({}),
)  # type: contextvars.ContextVar[Mapping[int, int]]

#: contextvars.ContextVar[bool]: Whether the Neighbor Discovery option list
#: :meth:`NDOptionField.unpack
#: <pcapkit.protocols.internet.icmpv6.schema.NDOptionField.unpack>` is unpacking
#: reads an option running past the end of the data as cut there, as Scapy 2.8.0
#: reads the octets it is given, under :data:`~pcapkit.utilities.config.MIMIC`
#: ``'scapy'``: from the start in a message the capture cuts (:issue:`3450`), and
#: past the whole addresses of an RDNSS or Address List option of an even Length
#: (:issue:`3498`), or of one whose Length runs past the message (:issue:`3499`),
#: and from any other option whose fields or Length run past it (:issue:`3517`),
#: in one its frame holds whole, so that no list reads another's.
#:
#: .. versionadded:: 1.13.0
scapy_nd_cut_list = contextvars.ContextVar('pcapkit.utilities.contextvars.scapy_nd_cut_list', default=False)

#: contextvars.ContextVar[int | None]: The stream position at which an RDNSS or
#: Address List option :meth:`NDOptionField._read_by_length
#: <pcapkit.protocols.internet.icmpv6.schema.NDOptionField._read_by_length>` reads
#: under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'`` ends by its Length,
#: where that runs past the message, so that the options past its whole addresses
#: read in the area up to there, as where the capture cuts the message at its
#: end; :data:`None` ahead of such an option (:issue:`3499`).
#:
#: .. versionadded:: 1.13.0
scapy_nd_list_end = contextvars.ContextVar(
    'pcapkit.utilities.contextvars.scapy_nd_list_end', default=None,
)  # type: contextvars.ContextVar[Optional[int]]

#: contextvars.ContextVar[Callable[[Any], object] | None]: How
#: :meth:`ICMPv6.unpack <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`
#: reads a Neighbor Discovery option, raising
#: :exc:`~pcapkit.utilities.exceptions.ProtocolError` where pcapkit refuses it,
#: while it reads a message held whole under
#: :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, so that the option list
#: reads an RDNSS or Address List option of an even Length to its Length
#: (:issue:`3498`), or one whose Length runs past the message to that Length,
#: cut at the message's end (:issue:`3499`), where pcapkit refuses an option
#: Scapy 2.8.0 reads past its whole addresses; :data:`None` outside such a read.
#:
#: .. versionadded:: 1.10.0
scapy_nd_option_reader = contextvars.ContextVar(
    'pcapkit.utilities.contextvars.scapy_nd_option_reader', default=None,
)  # type: contextvars.ContextVar[Optional[Callable[[Any], object]]]

#: contextvars.ContextVar[bool]: Whether the option
#: :meth:`NDOptionField._read_by_length
#: <pcapkit.protocols.internet.icmpv6.schema.NDOptionField._read_by_length>` reads
#: under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'`` is read to its Length
#: (:issue:`3498`), its addresses those its Length declares where it runs past
#: the message (:issue:`3499`).
#:
#: .. versionadded:: 1.13.0
scapy_nd_to_length = contextvars.ContextVar('pcapkit.utilities.contextvars.scapy_nd_to_length', default=False)

#: contextvars.ContextVar[bool]: Whether, under
#: :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, the Neighbor Discovery
#: options of an ICMPv6 message the capture cuts read as Scapy 2.8.0 reads the
#: octets captured: false while :meth:`ICMPv6.unpack
#: <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>` reads the message
#: again with an RDNSS or Address List option's list to its Length, as unset
#: reads it, where pcapkit refuses the octets the list leaves (:issue:`3450`),
#: but cut at the capture where that Length runs past the message its frame
#: declares (:issue:`3527`).
#:
#: .. versionadded:: 1.10.0
scapy_reads_captured = contextvars.ContextVar('pcapkit.utilities.contextvars.scapy_reads_captured', default=True)
