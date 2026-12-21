# -*- coding: utf-8 -*-
"""Short-Read Replay
=======================

.. module:: pcapkit.corekit.schema.short_read

:mod:`pcapkit.corekit.schema.short_read` carries a header cut short by the end of the
capture through to the protocol's info, by which a protocol rebuilt from that info
is cut back to the octets its header had (:issue:`1458`), for the layer base classes
and the PCAP global header alike, and tells a protocol's checks of a header parsed on
its own where the cut fell (:issue:`2880`), and those of its own length how many octets
were on the wire (:issue:`3531`, :issue:`3537`). Every cut is one :class:`Cut` record,
read through :func:`cut_at` and :func:`field_cut` and made through :func:`record_cut`,
an IP layer's framing through :func:`carry_framing` and :func:`framing_length`
(:issue:`3890`), and kept on an info or a data model through :func:`keep_cut`
(:issue:`4132`). It names the protocol and schema classes for type checking only,
since those import it. It is one of the :mod:`pcapkit.corekit.schema`
helpers shared across the schema layer, not part of the header schema framework in
:mod:`pcapkit.protocols.schema`; see :ref:`utilities-or-corekit`.

.. versionadded:: 1.6.0

   Moved here from ``pcapkit.protocols.schema.schema`` (:issue:`2674`).

.. versionchanged:: 1.9.0

   Renamed from ``pcapkit.corekit.schema.shortread`` (:issue:`3153`).

.. versionremoved:: 1.9.0

   ``pcapkit.corekit.schema.shortread``, now
   :mod:`pcapkit.corekit.schema.short_read` (:issue:`3153`).

"""

import collections.abc
import contextlib
import contextvars
import io
from typing import TYPE_CHECKING, cast

from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.declared_length import replay_declared
from pcapkit.utilities.contextvars import constructing, frame_depth, frame_length, replayed_missing

if TYPE_CHECKING:
    from typing import Any, Callable, Iterable, Iterator, Mapping, Optional, TypeVar

    from typing_extensions import Literal

    from pcapkit.corekit.infoclass import Info
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

    _PB = TypeVar('_PB', bound=ProtocolBase)

__all__ = ['Cut', 'cut_at', 'field_cut', 'record_cut', 'keep_cut', 'record_frame_cut', 'carry_cut', 'cut_pending',
           'keep_short_read', 'replay_short_read', 'hoist_short_read', 'cut_on_its_own', 'framing_length',
           'carry_framing', 'fill_short_options', 'ends_inside_option', 'option_data_length']

#: contextvars.ContextVar[Cut | None]: The record of where the data of the IP
#: layer enclosing the one being parsed ended on the wire, as :func:`carry_framing`
#: makes it and :func:`framing_length` reads it; :data:`None` where no IP layer
#: counted it. Only this module uses it, so it stays here (:issue:`2616`).
_framing_cut = contextvars.ContextVar(
    'pcapkit.corekit.schema.short_read._framing_cut', default=None,
)  # type: contextvars.ContextVar[Optional[Cut]]


def _frame_missing() -> 'int':
    """Count the octets the capture cut off the frame, as the layer being parsed reads them.

    Returns:
        Those :data:`~pcapkit.utilities.contextvars.frame_length` gives, or, in
        a rebuild, those its parse read at this depth, as
        :data:`~pcapkit.utilities.contextvars.replayed_missing` gives them; ``0``
        for none (:issue:`4101`).

    """
    lengths = frame_length.get()
    if lengths is not None:
        return max(lengths[1] - lengths[0], 0)
    return replayed_missing.get().get(frame_depth.get(), 0)


class _Pending(tuple):
    """The record :func:`carry_cut` leaves until a parse's own cut lands.

    It holds the record the packet held before, which :func:`cut_at` reads
    through it, so that only a landed cut counts.

    """

    @property
    def landed(self) -> 'Optional[Cut | tuple[str, int]]':
        """The record the packet held before, :data:`None` for none."""
        return cast('Optional[Cut | tuple[str, int]]', self[0])


class Cut(tuple):
    """Where a parse's data ended, and why.

    Args:
        field: The field the data ends inside.
        count: Octets of it read; in a record :func:`carry_framing` makes, the
            octets on the wire past it.
        cause: ``'capture'`` where the parse was told its data ends where the
            capture does, as a layer parsed on its own is (:issue:`2880`) and a
            list item the data ends inside (:issue:`2749`), so a field running
            past it is cut; ``'declared'`` where it ends at a length declared
            around it, which such a field overruns; ``'framing'`` where it ends
            at the length an IP layer around it declares, which bounds the
            octets on the wire counted past it (:func:`carry_framing`).

    A schema and the packet of its fields after the cut hold the one record,
    as ``__short_read__``, and its protocol's info its ``(field, count)`` pair,
    which a rebuild reads back as a record of its own parse's cause. It reads
    and compares as that pair, so a protocol reading the pair keeps working
    until it moves onto :func:`cut_at`.

    Its ``dropped``, set once :meth:`Schema.unpack
    <pcapkit.protocols.schema.Schema.unpack>` is done, is the octets the fields
    ran past a length ending with the data, which ``__length__`` drops so that
    a field past the cut reads none, save in a layout a forward match at or past
    the cut guessed; the measure of an option's fields reads them
    (:issue:`4068`). Its ``guessed`` is whether a
    :class:`~pcapkit.corekit.fields.misc.ForwardMatchField` matched at or past
    the cut guessed the layout after it, so that what is read inside that
    layout, whose packet holds the record as ``__guess__``, counts no drop
    either (:issue:`4068`). Its ``past`` is whether the fields being read are
    past a cut of cause ``'capture'``, so that a length a
    :class:`~pcapkit.corekit.fields.field.Field` resolves below zero from the
    zeros the cut left reads none (:issue:`2880`); :meth:`Schema.unpack
    <pcapkit.protocols.schema.Schema.unpack>` sets it there and clears it once
    done.

    .. versionadded:: 1.13.0

    """

    if TYPE_CHECKING:
        cause: 'Literal["capture", "declared", "framing"]'
        dropped: 'int'
        guessed: 'bool'
        past: 'bool'

    def __new__(cls, field: 'str', count: 'int',
                cause: 'Literal["capture", "declared", "framing"]' = 'capture') -> 'Cut':
        if cause not in ('capture', 'declared', 'framing'):
            raise ValueError(f'cut cause must be capture, declared or framing, not {cause!r}')
        self = super().__new__(cls, (field, count))
        self.cause = cause
        self.dropped = 0
        self.guessed = False
        self.past = False
        return self

    def __getnewargs__(self) -> 'tuple[str, int, Literal["capture", "declared", "framing"]]':  # type: ignore[override]
        return self.field, self.count, self.cause

    @property
    def field(self) -> 'str':
        """The field the data ends inside."""
        return cast('str', self[0])

    @property
    def count(self) -> 'int':
        """Octets of it read."""
        return cast('int', self[1])


def cut_at(holder: 'Schema | Mapping[str, Any] | ProtocolBase') -> 'Optional[Cut]':
    """The record of where the data ended.

    Args:
        holder: A schema just parsed, the packet its fields read, the info a
            protocol is rebuilt from, the protocol being rebuilt, or any other
            mapping, as the view of the fields a builder is handed.

    Returns:
        Its :class:`Cut`, or :data:`None` where the data held it whole. A
        ``(field, count)`` pair a protocol wrote itself reads as a capture cut.

    .. versionadded:: 1.13.0

    """
    # NOTE: A schema, an info and a protocol keep the record in their own dict, which a schema's items
    # hide; any other mapping holds it as an item. Schema is not imported here, as it imports this module.
    mapping = isinstance(holder, collections.abc.Mapping)
    record = vars(holder).get('__short_read__') if not mapping or hasattr(holder, '__dict__') else None
    if record is None and mapping:
        record = holder.get('__short_read__')
    if isinstance(record, _Pending):
        record = record.landed
    if record is None or isinstance(record, Cut):
        return record
    return Cut(*record)


def field_cut(schema: 'Schema', name: 'Optional[str]' = None, end: 'Optional[int]' = None, *,
              cause: 'Optional[Literal["capture", "declared", "framing"]]' = None) -> 'bool':
    """Tell a check of a schema whether the data ended before what it reads.

    Args:
        schema: The schema just parsed.
        name: Its field the check reads; :data:`None` for the whole schema.
        end: How many octets of ``name``, from its start, the check reads;
            :data:`None` for all of them.
        cause: Only a cut of this cause counts; :data:`None` for any.

    Returns:
        Whether its :class:`Cut` ends the data before those octets of ``name``,
        or inside a field whose ``sized_by`` names ``name``, or anywhere without
        a ``name``. So a cut waives only the check whose own field it cut.

    .. versionadded:: 1.13.0

    """
    record = cut_at(schema)
    if record is None or cause is not None and record.cause != cause:
        return False
    if name is None:
        return True
    for key in schema.__fields__:
        if key == record.field:
            return key != name or end is None or record.count < end
        if key == name:
            sized = schema.__fields__.get(record.field)
            return sized is not None and sized.sized_by == name
    return False


def record_cut(schema: 'Schema', field: 'str', count: 'int', *,
               cause: 'Literal["capture", "declared", "framing"]' = 'capture',
               packet: 'Optional[dict[str, Any]]' = None, replace: 'bool' = False) -> 'Cut':
    """Record where the data ended in a schema, unless it ended earlier.

    Args:
        schema: The schema being parsed.
        field: Its field the data ends inside.
        count: Octets of it read.
        cause: Why the data ended there; see :class:`Cut`.
        packet: Its packet, where the fields after ``field`` find the record,
            unless a forward match the data ended inside is there first.
        replace: Record it over the record there, as a rebuild does with the one
            its parse made (:issue:`2761`).

    Returns:
        The record ``schema`` keeps: the first one made, unless ``replace``.

    .. versionadded:: 1.13.0

    """
    record = cut_at(schema)
    if record is None or replace:
        record = schema.__dict__['__short_read__'] = Cut(field, count, cause)
        if packet is not None:
            packet.setdefault('__short_read__', record)
    return record


def keep_cut(info: 'Info', record: 'Optional[Cut]', width: 'Optional[int]' = None) -> 'None':
    """Record where the data ended on an info or a data model.

    Args:
        info: The info a protocol is rebuilt from, or the data model of a part of it.
        record: The cut, as :func:`cut_at` reads it; :data:`None` records nothing.
        width: The length the parse read the header at, which the rebuild is read at in turn,
            as :func:`keep_short_read` records it; :data:`None` for none.

    The cut is kept as its ``(field, count)`` pair, which :func:`cut_at` reads back.

    .. versionadded:: 1.13.0

    """
    if record is None:
        return
    update = {'__short_read__': tuple(record)}  # type: dict[str, Any]
    if width is not None:
        update['__short_width__'] = width
    info.__update__(update)


def carry_cut(packet: 'dict[str, Any]') -> 'dict[str, Any]':
    """Tell a parse that its data ends where the capture does.

    Args:
        packet: The packet the parse is given, marked in place.

    Returns:
        ``packet``. Its fields running past the length the parse is given are
        then the cut its :class:`Cut` records, of cause ``'capture'``, rather
        than an overrun; see :meth:`Schema.unpack
        <pcapkit.protocols.schema.Schema.unpack>`. Until that parse starts,
        ``packet`` holds a pending record, which :func:`cut_pending` tells and
        :func:`cut_at` reads through, as the record ``packet`` held before.

    .. versionadded:: 1.13.0

    """
    record = packet.get('__short_read__')
    if not isinstance(record, _Pending):
        packet['__short_read__'] = _Pending((record,))
    return packet


def cut_pending(packet: 'Mapping[str, Any]') -> 'bool':
    """Tell whether :func:`carry_cut` marked a packet, its parse not yet started.

    Args:
        packet: The packet a parse is given, or a field's own packet merged
            into it.

    Returns:
        Whether the parse given ``packet`` is told its data ends where the
        capture does.

    .. versionadded:: 1.13.0

    """
    return isinstance(packet.get('__short_read__'), _Pending)


def record_frame_cut(header: 'Schema') -> 'Optional[Cut]':
    """Record a frame the capture cut short on the field a header runs to its end in.

    Args:
        header: The header just parsed.

    Returns:
        The record ``header`` keeps, as :func:`cut_at` gives it.

    Where :data:`~pcapkit.utilities.contextvars.frame_length` says the capture
    cut the frame short, the field :meth:`Schema._frame_end_field
    <pcapkit.protocols.schema.Schema._frame_end_field>` names records the cut,
    through :func:`record_cut`; a header declaring where its message ends
    records none. :func:`keep_short_read` records it once a parse is done, and
    a protocol reading what that field holds records it first, so that a check
    there waives through :func:`field_cut` what the cut left (:issue:`3546`).

    .. versionadded:: 1.13.0

    """
    lengths = frame_length.get()
    if lengths is not None and lengths[1] > lengths[0]:
        name = header._frame_end_field()  # pylint: disable=protected-access
        if name is not None:
            record_cut(header, name, len(header.__buffer__[name]))
    return cut_at(header)


def keep_short_read(protocol: 'ProtocolBase', length: 'Optional[int]' = None) -> 'None':
    """Carry a parsed header's short read into the protocol's info.

    Args:
        protocol: Protocol instance, just parsed.
        length: Length of data the parse was given, :data:`None` for the octets
            it holds.

    Called by the layer base classes, and by the PCAP global
    :class:`~pcapkit.protocols.misc.pcap.header.protocol.Header`, once a parse is done.
    When the data ended inside one of the header's fields, ``info`` gains the ``__short_read__``
    record :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>`
    made, so that :meth:`Protocol.from_data
    <pcapkit.protocols.protocol.Protocol.from_data>` hands it to the rebuild,
    whose :meth:`Protocol.pack <pcapkit.protocols.protocol.Protocol.pack>` cuts
    the header back to what was captured before it is read (:issue:`1458`,
    :issue:`2703`). Beside it, ``__short_width__`` records the length the parse
    read the header at, which the rebuild is read at in turn, so that it holds
    the values its parse read (:issue:`2761`). Both keys are listed
    in :attr:`Data.__included__ <pcapkit.protocols.data.Data.__included__>`,
    so :meth:`Info.to_dict <pcapkit.corekit.infoclass.Info.to_dict>` carries them
    and ``from_data(info.to_dict())`` cuts its rebuild back too; they are absent
    for a header that was captured whole.

    Where the capture cut the frame short, as
    :data:`~pcapkit.utilities.contextvars.frame_length` gives its lengths, a
    layer whose message runs to the end of the frame records the cut too, on the
    field it runs to the end in, through :func:`record_frame_cut`, so its rebuild
    reads as cut, as the layer did inside the frame (:issue:`2711`). A layer
    whose own header declares where its message ends records none, whether the
    cut falls at that end or past it; see :meth:`Schema._frame_end_field
    <pcapkit.protocols.schema.Schema._frame_end_field>`. A layer whose message
    runs to the end of the frame also records, as ``__short_missing__``, the
    octets the capture cut off, which its payload reads from the frame's lengths
    too, so their rebuild counts them on the wire as their parse did
    (:issue:`4101`). A layer whose parse checked its lengths against the octets
    on the wire, as :func:`framing_length` counts them, records those past its
    data as ``__framing__``, so its rebuild on its own checks them as its parse
    did inside its frame (:issue:`4133`). A construction on its own records
    none, but a layer it parses as its payload does, as a parse inside a frame.

    A payload a rebuild parses afresh records the width its info records, which
    :attr:`ProtocolBase.__replayed_width__
    <pcapkit.protocols.protocol.ProtocolBase.__replayed_width__>` replays, over
    ``length``: rebuilt alone, a layer whose payload's length its parent gave
    passes its own octets instead (:issue:`4146`).

    .. versionchanged:: 1.13.0

       Records ``__framing__`` (:issue:`4133`), and a replayed width over
       ``length`` (:issue:`4146`).

    """
    header = cast('Optional[Schema]', getattr(protocol, '__header__', None))
    if header is None:
        return
    framing = vars(protocol).pop('__framing__', None)
    update = {} if framing is None else {'__framing__': framing}  # type: dict[str, Any]
    record = record_frame_cut(header)
    if record is not None:
        width = cast('Optional[int]', getattr(protocol, '__replayed_width__', None))
        if width is None:
            width = len(protocol._data) if length is None else length  # pylint: disable=protected-access
        update.update(__short_read__=tuple(record), __short_width__=width)
        missing = _frame_missing()
        if missing and header._frame_end_field() is not None:  # pylint: disable=protected-access
            update['__short_missing__'] = missing
    if update:
        protocol._info.__update__(update)  # pylint: disable=protected-access


def replay_short_read(protocol: '_PB', data: 'Any') -> '_PB':
    """Hold a protocol rebuilt by ``from_data`` to the octets its header had.

    Args:
        protocol: Protocol instance, just built by ``from_data``.
        data: The info it was built from.

    Returns:
        ``protocol`` itself.

    The layer base classes and the PCAP global
    :class:`~pcapkit.protocols.misc.pcap.header.protocol.Header` call it on what
    :meth:`Protocol.from_data <pcapkit.protocols.protocol.Protocol.from_data>`
    returns, which is cut back before it gets here: ``from_data`` hands the
    construction the ``__short_read__`` record that :func:`keep_short_read`
    left in ``data``, :meth:`Protocol.pack
    <pcapkit.protocols.protocol.Protocol.pack>` cuts the header it makes back
    to the octets captured through :meth:`Schema._cut_short_read
    <pcapkit.protocols.schema.Schema._cut_short_read>`, and
    :meth:`Protocol.__post_init__
    <pcapkit.protocols.protocol.Protocol.__post_init__>` has
    :meth:`~pcapkit.protocols.protocol.Protocol.read` parse those octets at the
    width ``__short_width__`` records, the one its parse read them at, so the
    rebuild is read and verified as its capture was (:issue:`2703`,
    :issue:`2761`).

    The record names the field the capture ended inside and how much of it
    there was. Everything in the rebuild from that point on is dropped, which
    on a rebuild cut back as above is nothing, and the header and the info
    keep the record (:issue:`1458`). A header cut short has no payload past
    it, so that point ends the rebuilt data, and what the protocol writes
    ahead of the header is kept: the HTTP/2 connection preface ``HTTP.pack``
    writes (:issue:`2665`). This holds while ``pack`` writes nothing after the
    header schema, as no protocol rebuilt here does; a trailer would keep as
    many of the cut octets.

    """
    pair = data.get('__short_read__') if isinstance(data, collections.abc.Mapping) else None
    record = None if pair is None else cut_at(data)
    header = cast('Optional[Schema]', getattr(protocol, '__header__', None))
    if record is None or header is None:
        return protocol

    name, count = record
    # NOTE: Where the header starts, past what is written ahead of it (#2665); the
    # width is summed from the buffers, as ``Schema.unpack`` sums it, not repacked.
    offset = len(protocol._data) - sum(map(len, header.__buffer__.values()))  # pylint: disable=protected-access
    for key in header.__fields__:
        if key == name:
            offset += min(count, len(header.__buffer__[key]))
            break
        offset += len(header.__buffer__[key])
    else:
        return protocol

    # NOTE: An info holds the pair alone, so the record keeps the cause the rebuild's own parse gave it.
    current = cut_at(header)
    record_cut(header, name, count, cause=record.cause if current is None else current.cause, replace=True)
    header._cut_short_read()  # pylint: disable=protected-access

    # pylint: disable=protected-access
    protocol._data = protocol._data[:offset]
    protocol._file = io.BytesIO(protocol._data)
    protocol.__cached__.pop('__len__', None)
    protocol._info.__update__({'__short_read__': pair})
    return protocol


def hoist_short_read(schema: 'Schema', name: 'str', parts: 'Iterable[Optional[Schema]]') -> 'None':
    """Record on ``schema`` a short read only the schemas in its field ``name`` recorded.

    Args:
        schema: The header just parsed.
        name: Its field holding ``parts``.
        parts: The schemas read in that field, :data:`None` for one absent.

    Each of ``parts`` must read to the end of the data, so a field there that reads
    short has reached it, and the record names ``name`` with every octet of it
    read. Elsewhere a nested record need not mean that: hoisting one in
    :func:`keep_short_read` marks a complete TCP segment with a malformed MPTCP DSS
    option as cut (:issue:`2660`). IGMPv3 and ICMPv6 hoist the record of a message
    body counting records the data ends before.

    .. versionadded:: 1.7.0

    """
    if cut_at(schema) is not None:
        return
    for part in parts:
        record = None if part is None else cut_at(part)
        if record is not None:
            record_cut(schema, name, len(schema.__buffer__[name]), cause=record.cause)
            return


def cut_on_its_own(header: 'Schema', name: 'Optional[str]' = None, end: 'Optional[int]' = None) -> 'bool':
    """Tell a check of a header parsed on its own whether the data ended before what it reads.

    Args:
        header: The header just parsed.
        name: Its field the check reads; :data:`None` for the whole header.
        end: How many octets of ``name``, from its start, the check reads;
            :data:`None` for all of them.

    Returns:
        Whether ``header`` was parsed with no layer before it, as
        :data:`~pcapkit.utilities.contextvars.frame_depth` tells, and the short
        read it records ends the data before those octets of ``name``, as
        :func:`field_cut` tells.

    On its own the end of the data is a cut (:issue:`2880`), so a value past it is a
    zero the cut left, not one read. A check that would refuse such a value leaves it
    to the short read, as a field callback does (:issue:`2727`), and so does one refusing
    a header length the data ends inside, refused on :issue:`1404` because the rebuild
    filled the zeros in, which the short read now cuts back. Inside a frame its lengths
    say where the message ends, so such a check refuses as before.

    .. versionadded:: 1.7.0

    """
    return not frame_depth.get() and field_cut(header, name, end)


def framing_length(protocol: 'ProtocolBase', octets: 'int', length: 'int') -> 'Optional[int]':
    """Tell a check of a layer's own length how many octets were on the wire for it.

    Args:
        protocol: Protocol instance, its header just parsed.
        octets: Octets of its data the length counts.
        length: Length of data its read was given.

    Returns:
        ``octets`` and the octets on the wire past its data: ``length`` less its
        data's own, as the layer before it declares them, or those the capture cut
        off the frame, as :data:`~pcapkit.utilities.contextvars.frame_length` gives
        its lengths or, in a rebuild,
        :data:`~pcapkit.utilities.contextvars.replayed_missing` those its parse
        counted, whichever is more, but no more than the enclosing IP layer had
        on the wire past its own, as the ``'framing'`` record :func:`carry_framing`
        makes counts them, or all of those where that layer declares none, the
        record then of cause ``'capture'`` (:issue:`3541`). A construction returns
        this count too, its data ending with the packet, and a layer rebuilt on
        its own ``octets`` and those its parse counted inside its frame, as its
        ``__framing__`` record gives them (:issue:`4133`).
        :data:`None` in two cases: a header the data ends inside, and a layer
        parsed on its own, whose data's end is a cut (:issue:`2880`), or
        rebuilt from one.

    Inside a layer that declares its payload's length, the frame's lengths are
    cleared (:issue:`2653`), so that layer's declared length bounds the octets
    counted, and so do the octets the enclosing IP layer had on the wire, as
    Wireshark's framing length is bounded by both (:issue:`3537`).
    :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` and
    :class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6` check their lengths
    with it under :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``
    (:issue:`3531`, :issue:`3537`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       A rebuild counts the octets the capture cut off the frame, as its parse
       did (:issue:`4124`). A parse or a rebuild, the parse of a construction's
       payload among them, leaves the octets it counted past its data on
       ``protocol``, for :func:`keep_short_read` to record, and a construction on
       its own leaves none; a layer rebuilt on its own counts those its parse
       recorded (:issue:`4133`).

    """
    header = cast('Schema', protocol.__header__)
    record = cut_at(header)
    if record is not None and record.field != header.__payload__:
        return None
    if frame_depth.get() or constructing.get() == 'fields':
        # NOTE: A rebuild has no frame's lengths, but replays the octets its parse counted from them (#4124).
        cut = max(length - len(protocol), 0, _frame_missing())
        carried = _framing_cut.get()
        if carried is not None:
            cut = min(cut, carried.count) if carried.cause == 'framing' else max(cut, carried.count)
    else:
        # NOTE: Rebuilt on its own, a layer its parse checked inside a frame counts what that parse did (#4133).
        cut = protocol.__framing__
        if cut is None:
            return None
    if constructing.get() != 'fields':
        protocol.__framing__ = cut
    return octets + cut


@contextlib.contextmanager
def carry_framing(framing: 'Optional[int]', octets: 'int', declared: 'bool' = True) -> 'Iterator[None]':
    """Bound the framing length of the layers an IP layer carries by its own.

    Args:
        framing: The IP layer's framing length, as :func:`framing_length` gave it,
            :data:`None` where it gave none.
        octets: Octets of its data that length counts.
        declared: Whether the IP layer declares its payload's length.

    Its payload is read with a :class:`Cut` of its payload, of cause
    ``'framing'``, counting the octets on the wire past its data, ``framing``
    less ``octets``, as the most :func:`framing_length` counts past the data of
    an IP layer inside it, through any layer between them. So a declared length
    past the wire hides no flag of the layer it carries, as Wireshark flags both
    (:issue:`3537`). A layer declaring none, as behind an IPv4 Total Length of 0,
    hands those octets on as a cut, of cause ``'capture'``, as the frame's lengths
    are handed on (:issue:`2689`, :issue:`3541`). With ``framing`` :data:`None`
    nothing is carried. A context holds the record, since a layer between, as
    GRE, hands no packet on.

    .. versionadded:: 1.10.0

    """
    if framing is None:
        yield
        return
    token = _framing_cut.set(Cut('payload', framing - octets, 'framing' if declared else 'capture'))
    try:
        yield
    finally:
        _framing_cut.reset(token)


def fill_short_options(data: 'Any', options: 'Any', size: 'int', zero: 'tuple[Any, Any]',
                       padding: 'Optional[bytes]' = None, *,
                       width: 'Optional[Callable[[Any, Any], int]]' = None) -> 'tuple[Any, Optional[bytes]]':
    """Fill out an options area a short read ended inside, so a rebuild writes its length.

    Args:
        data: The data model a protocol is rebuilt from.
        options: Its options, keyed by code, as the protocol's ``read`` gives them, or
            :data:`None` for none.
        size: Octets its header length gives the options area.
        zero: The code and data model of the one-octet option a zero octet reads as.
        padding: Octets it records after an End of Option List, or :data:`None` where
            the protocol records none.
        width: The octets the protocol's maker writes for an option, given its code
            and data, or :data:`None` where the protocol gives none.

    Returns:
        ``options`` and ``padding`` to ``size`` octets where ``data`` records a short
        read: past ``size``, trailing ``zero`` options dropped; short of it, filled out
        with zero octets, after ``padding`` where the options end with ``zero``, else
        as that many ``zero`` options. An option counts as the octets its
        ``__declared__`` holds, which ``make`` writes in its place, or else as its
        ``length``, or as ``width`` gives for one without.

    A header length the data ends before is read as parsed on its own
    (:func:`cut_on_its_own`), but ``make`` writes the length of the options it is
    given, which past the cut are the octets captured of the option the cut is
    inside (:issue:`3830`) and the end of the list its zeros read as. Whatever is
    filled or dropped lies past the cut, so the rebuild's cut back leaves the
    octets and the header length its parse read (:issue:`2880`).

    .. versionadded:: 1.7.0

    .. versionchanged:: 1.12.1

       An option counts as the octets its ``__declared__`` holds (:issue:`3830`).

    .. versionchanged:: 1.13.0

       An option without ``length`` counts as the octets ``width`` gives (:issue:`4078`).

    """
    if options is None or cut_at(data) is None:
        return options, padding

    def octets(code: 'Any', option: 'Any') -> 'int':
        declared = replay_declared(option)
        if declared is not None:
            return len(declared)
        if width is not None and getattr(option, 'length', None) is None:
            return width(code, option)
        return cast('int', option.length)

    items = list(options.items(multi=True))
    fill = size - sum(octets(code, option) for code, option in items) - len(padding or b'')
    if fill < 0:
        while fill < 0 and items and items[-1][0] == zero[0]:
            fill += octets(*items.pop())
        options = OrderedMultiDict(items)
    if fill <= 0:
        return options, padding
    if padding is not None and items and items[-1][0] == zero[0]:
        return options, padding + bytes(fill)
    return OrderedMultiDict([*items, *[zero] * fill]), padding


def ends_inside_option(options: 'Any', count: 'int') -> 'bool':
    """Tell whether the first ``count`` octets of an options area end inside one of its options.

    Args:
        options: The options read from the area, keyed by code, each with the
            ``length`` it declares.
        count: Octets of the area the data holds.

    Returns:
        Whether an option starts before ``count`` octets and declares more than them.

    Such an option, rebuilt by the values it holds rather than by the length it
    declares, writes neither its own length nor the header length before it as
    parsed (:issue:`1404`), unless its data keeps the octets captured for the
    rebuild to write, as TCP's and IPv4's do (:issue:`3830`).

    .. versionadded:: 1.7.0

    .. versionchanged:: 1.12.1

       TCP and IPv4 read a header the data ends inside an option of short on its
       own, rather than refusing it through this (:issue:`3830`).

    """
    offset = 0
    for _, option in options.items(multi=True):
        if offset >= count:
            return False
        offset += option.length
        if offset > count:
            return True
    return False


def option_data_length(less: 'int', type_field: 'str' = 'type') -> 'Callable[[dict[str, Any]], int]':
    """Size an option's field running to the end of its ``length``.

    Args:
        less: Octets of the option before the field.
        type_field: Name of the option's field holding its type, before ``length``.

    Returns:
        A callback giving the field ``length - less`` octets, which the field
        refuses where negative. Where :meth:`Schema.unpack
        <pcapkit.protocols.schema.Schema.unpack>` records the data ending inside
        ``type_field`` or ``length``, the callback gives zero instead, as that
        ``length`` is not read but left zero by the cut.

    The TCP, IPv4 and DCCP options size their fields so, leaving an option the data
    ends inside before its ``length`` is read whole to the short read
    (:issue:`3830`, :issue:`3832`), as a field callback does (:issue:`2727`).

    .. versionadded:: 1.12.1

    """
    def length(pkt: 'dict[str, Any]') -> 'int':
        size = cast('int', pkt['length']) - less
        if size >= 0:
            return size
        record = cut_at(pkt)
        return 0 if record is not None and record.field in (type_field, 'length') else size
    return length
