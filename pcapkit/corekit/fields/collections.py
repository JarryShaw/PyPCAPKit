# -*- coding: utf-8 -*-
"""container field class"""

import io
from typing import TYPE_CHECKING, Generic, NamedTuple, TypeVar, cast

from pcapkit.corekit.fields.field import FieldBase, _give_back_fill, _zero_filled_items
from pcapkit.corekit.fields.misc import ForwardMatchField, SchemaField
from pcapkit.corekit.fields.numbers import NumberField
from pcapkit.corekit.io import _read_stream
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.conditional import _present
from pcapkit.corekit.schema.octets import as_octets
from pcapkit.corekit.schema.short_read import carry_cut, cut_at
from pcapkit.utilities.conformance import Verdict, engine_verdict, nonconforming
from pcapkit.utilities.exceptions import FieldValueError, ProtocolError
from pcapkit.utilities.warnings import hold_warnings

__all__ = [
    'ListField', 'OptionField',
    'LengthMismatch',
]

if TYPE_CHECKING:
    from collections import defaultdict
    from enum import IntEnum as StdlibEnum
    from typing import IO, Any, Callable, Optional, Self, Type

    from aenum import IntEnum as AenumEnum

    from pcapkit.protocols.schema import Schema
    from pcapkit.utilities.conformance import Site

    #: How an engine frames and reports an option whose Length disagrees with
    #: its fields, as the verdict at an :class:`OptionField`'s ``length_site``.
    LengthMimic = Optional[Verdict]

_TL = TypeVar('_TL', 'Schema', 'FieldBase', 'bytes')
_TS = TypeVar('_TS', bound='Schema')


class LengthMismatch(NamedTuple):
    """An option whose Length disagrees with its fields, as :class:`OptionField` read it.

    :class:`OptionField` hands it, after the option, to
    :func:`~pcapkit.utilities.conformance.engine_verdict` at the field's
    ``length_site``.

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Handed to :func:`~pcapkit.utilities.conformance.engine_verdict` at
       ``length_site`` in place of ``length_mimic`` (:issue:`4356`), and its
       ``fields`` counts the fields after the one the data ends inside too
       (:issue:`4068`).

    """

    #: Octets its Length declares, as the field's ``option_length`` gives them.
    declared: 'int'
    #: Octets its fields take, read or not.
    fields: 'int'
    #: Whether the data ends before its fields do, the data past the list's area
    #: counted, as an engine reading the whole packet would read on into it.
    past: 'bool'
    #: Octets of the list before it.
    offset: 'int'
    #: Octets of the list from where it begins.
    left: 'int'


class _ShortReadTracker:
    """Stream proxy recording whether a read came back short.

    Args:
        file: Stream to read from.

    Only the ``read``, ``seek`` and ``tell`` calls that
    :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>` and
    :meth:`OptionField.unpack` make are delegated.

    """

    __slots__ = ('_file', 'short')

    def __init__(self, file: 'IO[bytes]') -> 'None':
        self._file = file
        #: bool: Whether a read since the last reset returned fewer octets than
        #: it asked for.
        self.short = False

    def read(self, size: 'Optional[int]' = -1) -> 'bytes':
        """Read ``size`` octets, noting a short read."""
        if size is None:
            size = -1
        data = self._file.read(size)
        if 0 <= size and len(data) < size:
            self.short = True
        return data

    def seek(self, offset: 'int', whence: 'int' = io.SEEK_SET) -> 'int':
        """Seek the underlying stream."""
        return self._file.seek(offset, whence)

    def tell(self) -> 'int':
        """Tell the underlying stream's position."""
        return self._file.tell()


class _FieldReads:
    """Option proxy recording the fields a measure reads.

    Args:
        option: Option unpacked schema.

    :meth:`OptionField._read_by_length` hands it to ``option_length``, to tell
    whether the Length that measure reads lies wholly before the field the
    data ends inside (:issue:`3258`).

    """

    __slots__ = ('_option', 'names')

    def __init__(self, option: 'Any') -> 'None':
        self._option = option
        #: set[str]: Names of the fields read, by item or by attribute.
        self.names = set()  # type: set[str]

    def __getitem__(self, name: 'str') -> 'Any':
        self.names.add(name)
        return self._option[name]

    def __getattr__(self, name: 'str') -> 'Any':
        self.names.add(name)
        return getattr(self._option, name)


class ListField(FieldBase[bytes | list[_TL]], Generic[_TL]):
    """Field list for protocol fields.

    Args:
        length: Field size (in bytes); if a callable is given, it should return
            an integer value and accept the current packet as its only argument.
        item_type: Field type of the contained items.
        callback: Callback function to be called upon
            :meth:`self.__call__ <pcapkit.corekit.fields.field.FieldBase.__call__>`.
        count: Number of items a field before this one counts, for a list
            running to the end of the data; if a callable is given, it should
            return an integer value and accept the current packet as its only
            argument. A negative value, the default, counts none.

    This field is used to represent a list of fields, as in the case of lists of
    constant-length-field items in a protocol.

    A list whose octets hold fewer items than ``count`` ended with the data
    before the rest, and reports them as :attr:`shortfall`, so that
    :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>`
    records the cut; the items absent are not made up. A schema item it counts
    is read through :func:`~pcapkit.corekit.schema.short_read.carry_cut`, since
    its octets end where the data does, so an item the data ends inside records the cut as its short
    read rather than warn that its fields run past the length it was given. A
    subclass may end the list before its octets do, through :meth:`_reads_on`.

    Raises:
        TypeError: If ``item_type`` declares a value rule, which
            :func:`~pcapkit.corekit.schema.value_rules.check_rules` would not
            check (:issue:`4323`).

    .. versionchanged:: 1.6.0

       Takes ``count`` (:issue:`2711`), and reads a schema item it counts as
       ending with the data (:issue:`2749`).

    """

    @property
    def length(self) -> 'int':
        """Field size."""
        return self._length

    @property
    def optional(self) -> 'bool':
        """Field is optional."""
        return True

    @property
    def count(self) -> 'int':
        """Number of items counted; negative where none are."""
        return self._count

    @property
    def shortfall(self) -> 'int':
        """Number of the items counted that the octets last unpacked did not hold."""
        return self._shortfall

    def __init__(self, length: 'int | Callable[[dict[str, Any]], int]' = lambda _: -1,
                 item_type: 'Optional[FieldBase]' = None,
                 callback: 'Callable[[Self, dict[str, Any]], None]' = lambda *_: None,
                 count: 'int | Callable[[dict[str, Any]], int]' = -1) -> 'None':
        #self._name = '<list>'
        if not hasattr(self, '_name'):
            self._name = f'<{type(self).__name__[:-5].lower()}>'

        if item_type is not None and item_type.rule is not None:
            raise TypeError(f'{type(self).__name__}: {type(item_type).__name__} declares a value rule, '
                            'which no item holds')
        self._callback = callback
        self._item_type = item_type

        self._length_callback = None
        if not isinstance(length, int):
            self._length_callback, length = length, -1
        self._length = length
        self._template = '0s'

        self._count_callback = None
        if not isinstance(count, int):
            self._count_callback, count = count, -1
        self._count = count
        self._shortfall = 0

    def __call__(self, packet: 'dict[str, Any]') -> 'Self':
        """Update field attributes.

        Args:
            packet: Packet data.

        Returns:
            Updated field instance.

        This method will return a new instance of :class:`ListField`
        instead of updating the current instance.

        """
        new_self = self.__copy__()
        new_self._callback(new_self, packet)
        if new_self._length_callback is not None:
            new_self._length = new_self._length_callback(packet)
            new_self._template = f'{new_self._length}s'
        if new_self._count_callback is not None:
            new_self._count = new_self._count_callback(packet)
        return new_self

    def pack(self, value: 'Optional[bytes | list[_TL]]', packet: 'dict[str, Any]') -> 'bytes':
        """Pack field value into :obj:`bytes`.

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Packed field value.

        Without an ``item_type``, :meth:`unpack` returns the field's octets as
        a single :obj:`bytes`, so such a value, any bytes-like one, is written
        as its octets rather than iterated item by item, as is a bytes-like
        item, read as :func:`~pcapkit.corekit.schema.octets.as_octets` reads it.

        Raises:
            FieldValueError: If ``value`` is bytes-like and the items are
                schemas, as :meth:`unpack` reads them, or if an item of an
                untyped list is neither a schema nor bytes-like.

        .. versionchanged:: 1.13.0

           Any bytes-like value or item packs as its octets, where one other
           than :obj:`bytes` was refused, an item of a typed list with
           :exc:`TypeError` (:issue:`4215`). A bytes-like value of a list of
           schemas is refused with :exc:`~pcapkit.utilities.exceptions.FieldValueError`,
           where non-empty octets raised :exc:`AttributeError` and empty ones
           packed nothing (:issue:`4256`).

        """
        if value is None:
            return b''
        if self._item_type is None:
            octets = as_octets(value)
            if octets is not None:
                return octets
        # NOTE: Items are schemas as ``unpack`` decides; octets would hand each an int (#4256).
        elif (isinstance(self._item_type, SchemaField) and not isinstance(value, (list, tuple))
              and as_octets(value) is not None):
            raise FieldValueError(f'Field {self.name} has invalid value: octets, not a list of schemas.')

        from pcapkit.protocols.schema import Schema  # pylint: disable=import-outside-toplevel

        temp = []  # type: list[bytes]
        for item in value:
            if isinstance(item, Schema):
                temp.append(item.pack(packet))
                continue
            octets = as_octets(item)
            if octets is not None:
                temp.append(octets)
            elif self._item_type is not None:
                temp.append(self._item_type.pack(item, packet))
            else:
                raise FieldValueError(f'Field {self.name} has invalid value.')
        return b''.join(temp)

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> 'bytes | list[_TL]':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        Raises:
            FieldValueError: If the items overrun the field, if a schema item
                consumes nothing from ``buffer``, or if schema items short of the
                field's length cannot be zero-filled.

        When ``buffer`` falls short of the field's length, the item it ends
        inside is read as though its missing octets were zeros, as
        :meth:`FieldBase.unpack <pcapkit.corekit.fields.field.FieldBase.unpack>`
        reads any other field, and the list ends with that item: none is read
        from past the data, which holds no octet of it. A ``__data_present__``
        key in ``packet`` says that ``buffer`` holds the data that many octets
        in, and past them the zeros an enclosing list of schema items was
        filled out with, as :meth:`Schema.unpack
        <pcapkit.protocols.schema.Schema.unpack>` tells the fields of the item
        the data ends inside; the list then ends with the data there.

        A ``__zero_tail__`` key in ``packet``, true, says instead that the
        octets past ``buffer`` are zeros of the data, as radiotap.org reads the
        octets a producer leaves off a TLV item (:issue:`2655`), so the list
        reads its items on through them to its length.

        A schema item running past the field's octets warns, as any field
        running past its length does (:issue:`2749`), unless
        :meth:`_refuses_overrun` says the list's reader refuses it, the refusal
        then being the only signal.

        .. versionchanged:: 1.6.0

           A list the data ends inside ends with the data, the item it ends
           inside read with its missing octets as zeros, where a schema item
           past the data was refused as consuming nothing and a plain value
           past it was read as zeros, and so does a list in an item the data
           ends inside (:issue:`2686`, :issue:`2756`, :issue:`2760`).

        .. versionchanged:: 1.12.1

           A schema item running past the octets of a list whose reader refuses
           it warns nothing before the refusal (:issue:`3791`).

        .. versionchanged:: 1.13.0

           A list, or an item in it, sized past what one read can take reads as
           one sized past its octets does, rather than raising
           :exc:`OverflowError` or :exc:`MemoryError` (:issue:`4092`).

        """
        length = self._length
        if isinstance(buffer, bytes):
            file = io.BytesIO(buffer)  # type: IO[bytes]
        else:
            file = buffer

        if self._item_type is None:
            # NOTE: Read in steps, so a length past the octets gives them (#4092).
            return _read_stream(file, length)

        # NOTE: ``SchemaField`` is imported at module level: a re-executed ``misc`` (as the #439 tests
        # force) would mint a second class this ``isinstance`` misses, mis-sizing items (#525).
        is_schema = isinstance(self._item_type, SchemaField)
        if length > 0:
            start = file.tell()
            octets = file.seek(0, io.SEEK_END) - start
            file.seek(start, io.SEEK_SET)
            # NOTE: Past ``__data_present__`` octets the buffer holds an enclosing fill (#2760).
            held = cast('int', packet.get('__data_present__', -1))
            present = held if 0 <= held < octets else octets
            # NOTE: Octets past the data that are zeros of it are read as items too (#2655, #2760).
            stop = -1 if packet.get('__zero_tail__') else present
            if present < length and is_schema:
                with _zero_filled_items(self.name, length, file.read(), present) as filled:
                    return self._unpack_items(filled, packet, is_schema, stop)
            if present < length and stop >= 0:
                # NOTE: A plain value the data ends inside zero-fills itself, as any field does.
                items = self._unpack_items(file, packet, is_schema, present)
                _give_back_fill(octets - (file.tell() - start))
                return items
        return self._unpack_items(file, packet, is_schema)

    def _unpack_items(self, file: 'IO[bytes]', packet: 'dict[str, Any]', is_schema: 'bool',
                      present: 'int' = -1) -> 'list[_TL]':
        """Unpack the field's items from ``file``.

        Args:
            file: Stream the items are read from.
            packet: Packet data.
            is_schema: Whether the items are schemas.
            present: Octets of ``file`` the data holds, past which ``file``
                ends or holds zeros a fill made up; negative where it holds the
                data to the field's length.

        Returns:
            Unpacked items.

        Raises:
            FieldValueError: If the items overrun the field, or if a schema item
                consumes nothing from ``file`` -- see the note below.

        """
        length = self._length
        item_type = cast('FieldBase', self._item_type)

        # NOTE: A schema item that reads nothing records ``len(data) == 0`` and would spin forever, so
        # progress is measured by stream position (#431); ``start`` turns positions into field offsets.
        start = offset = file.tell()
        # NOTE: The stream holds the list's octets alone, so an item running past them reads short (#3791).
        tracker = _ShortReadTracker(file) if is_schema and self._refuses_overrun(present >= 0) else None
        if tracker is not None:
            file = tracker  # type: ignore[assignment]

        temp = []  # type: list[_TL]
        while length > 0:
            # NOTE: An item starting past the octets present would be made of the zero-fill alone,
            # or of nothing, one the capture never held, so the list ends with the data (#2756, #2760).
            if 0 <= present <= offset - start:
                # NOTE: A length no whole number of plain values fills is refused, as it is whole.
                if not is_schema and length % item_type(packet).length:
                    raise FieldValueError(f'Field {self.name} has invalid length.')
                break
            if not self._reads_on(temp, length, packet):
                break
            field = item_type(packet)

            if is_schema:
                # NOTE: A counted list runs to the end of the data, so an item it counts
                # running past the octets left is cut, not overrunning a length (#2749).
                context = carry_cut(dict(packet)) if len(temp) < self._count else packet
                # NOTE: The item the data ends inside reads the fill past it, which the lists in it
                # are told of, so they end with the data too (#2760).
                if present >= 0:
                    context = dict(context, __data_present__=present - (offset - start))
                if tracker is not None:
                    # NOTE: An item running past the list takes the warnings of its read with it, as its
                    # reader refuses it; one kept hands them on, for a trial parse to keep or drop (#3791).
                    tracker.short = False
                    with hold_warnings(hand_on=True) as held:
                        held.discard = True
                        data = cast('SchemaField', field).unpack(file, context)
                        held.discard = tracker.short
                else:
                    data = cast('SchemaField', field).unpack(file, context)

                end = file.tell()
                if end <= offset:
                    # NOTE: ``len(temp)`` counts items already parsed, so it reads "after N item(s)",
                    # not an ordinal that would be off by one.
                    raise FieldValueError(
                        f'Field {self.name} has an item that consumed no data: '
                        f'after {len(temp)} item(s), at offset {offset - start} of '
                        f'{self._length}, with {length} octet(s) of the field '
                        f'left to parse'
                    )
                offset = end

                length -= len(data)
                if length < 0:
                    raise FieldValueError(f'Field {self.name} has invalid length.')
            else:
                length -= field.length
                if length < 0:
                    raise FieldValueError(f'Field {self.name} has invalid length.')

                # NOTE: Read in steps, as the list's own read is, so the item refuses its octets (#4092).
                buffer = _read_stream(file, field.length)
                data = field.unpack(buffer, packet)
                offset = file.tell()

            temp.append(data)

        # NOTE: Items are read to the end of the octets, so those counted past them are
        # not there to read: the data ended first, and the field reads short (#2711).
        if self._count >= 0:
            self._shortfall = max(self._count - len(temp), 0)
        return temp

    def _reads_on(self, items: 'list[_TL]', left: 'int',  # pylint: disable=unused-argument
                  packet: 'dict[str, Any]') -> 'bool':  # pylint: disable=unused-argument
        """Whether :meth:`unpack` reads an item past those it has read.

        Args:
            items: Items read so far.
            left: Octets of the field left to read.
            packet: Packet data.

        Returns:
            :data:`True`, so that the list reads items to the end of its octets.
            A list whose octets may run on past its items, as Additional Data
            follows the records of an MLDv2 Report, may override this, as
            :class:`~pcapkit.protocols.internet.icmpv6.schema.MLDv2RecordField`
            does; the octets past the items read are left in the field's
            buffer, for the schema to reclaim.

        .. versionadded:: 1.10.0

        """
        return True

    def _refuses_overrun(self, cut: 'bool') -> 'bool':  # pylint: disable=unused-argument
        """Whether the reader of the list refuses a schema item running past its octets.

        Args:
            cut: Whether the data ends inside the list's octets.

        Returns:
            :data:`False`, so that such an item warns, as a field running past
            its length does (:issue:`2749`). A list whose reader refuses the
            overrun overrides this, as
            :class:`~pcapkit.protocols.link.ppp.schema.OptionListField` does, and
            the warnings of the item's read go with it, the refusal being the
            only signal (:issue:`3791`).

        .. versionadded:: 1.12.1

        """
        return False


class OptionField(ListField, Generic[_TS]):
    """Field list for protocol options.

    Args:
        length: Field size (in bytes); if a callable is given, it should return
            an integer value and accept the current packet as its only argument.
        base_schema: Base schema for option fields.
        type_name: Name of the option type field.
        registry: Option registry, as in a mapping from option types (enumeration
            values) to option schemas, with the default value being the unknown
            option schema.
        eool: Enumeration of the EOOL (end-of-option-list, or equivalent) option
        callback: Callback function to be called upon
            :meth:`self.__call__ <pcapkit.corekit.fields.field.FieldBase.__call__>`.
        option_length: Octets an option takes as its Length declares them,
            given the option unpacked, or a negative value for one declaring
            none; :data:`None` takes the octets its fields read.
        length_site: Site of its package's ``mimic`` module whose verdict, as
            :func:`~pcapkit.utilities.conformance.engine_verdict` gives it for
            the option and its :class:`LengthMismatch`, says what the engine
            :envvar:`PCAPKIT_MIMIC` names does with an option whose Length, given
            ``option_length``, disagrees with its fields; :data:`None` where
            every engine is as unset.
        cut_by_length: Read an option the capture cuts after its Length within
            that Length, as a whole option is, rather than leave it as the
            zeros the cut leaves past the data (:issue:`3871`).

    This field is used to represent a list of fields, as in the case of lists of
    options and/or parameters in a protocol.

    Given ``option_length``, each option ends where its Length says, whatever
    its fields read, so the options after one whose Length disagrees with its
    fields are read where they begin (:issue:`3236`), none of their octets taken
    into the fields it leaves out (:issue:`3258`). Octets the Length declares
    past the fields are kept as the option's ``__remainder__``, at the
    ``__remainder_offset__`` they begin at, as :meth:`Schema.to_dict
    <pcapkit.protocols.schema.Schema.to_dict>` describes, and :meth:`pack`
    writes them back. A Length ending inside the fields is read as a short read,
    which :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>`
    records, so the option packs back the octets it declares alone. Either way
    the option breaks its format, which
    :func:`~pcapkit.utilities.conformance.nonconforming` reports, unless
    :meth:`_accepts_length_mismatch` refuses such an option outright. Under
    ``cut_by_length``, an option the capture cuts after its Length is read
    within it too, a short read holding an empty ``__remainder__``
    (:issue:`3871`). Under :envvar:`PCAPKIT_MIMIC`, the verdict at
    ``length_site`` frames and reports it as the engine named does
    (:issue:`3296`):

    * :data:`None` -- the option ends at its Length, and is warned of on a
      parse and a rebuild and refused on a construction, as unset or as an
      engine that flags it is (:issue:`3316`);
    * ``'accept'`` -- it ends at its Length, read and built silently;
    * ``'fields'`` -- it ends where its fields do, the next option read from
      there and the Length kept for a rebuild, read and built silently;
    * ``'fields-flagged'`` -- it ends as for ``'fields'``, and is reported as
      for :data:`None`, as an engine that flags it is (:issue:`3850`);
    * ``'refuse'`` -- it is refused on a parse and on a construction.

    Note:
        :meth:`self.unpack <unpack>` selects an option's schema by reading the
        ``type_name`` field of ``base_schema`` **alone** off the front of the
        option, instead of unpacking the whole base schema and keeping only that
        one value. That is only the same read when the following hold of the type
        field:

        1. it is the base schema's **first** field, so that it is what sits at the
           front of the option;
        2. it is a :class:`~pcapkit.corekit.fields.numbers.NumberField`, so that
           :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>`
           reads it through its ordinary per-field branch;
        3. its length is a fixed integer rather than a callable, so that its width
           does not depend on packet data the shortcut has not read.

        All of that is true of every :class:`~pcapkit.corekit.fields.collections.OptionField`
        declared in this package. A base schema registered from outside it -- cf.
        :mod:`pcapkit.foundation.registry` -- need not satisfy it, and is **not**
        rejected: such a base schema is unpacked in full. It parses correctly and
        pays the cost of the second parse. Only the shortcut is withheld, so a base schema whose type field
        comes second cannot be silently misread.

    .. versionchanged:: 1.10.0

       Takes ``option_length`` (:issue:`3236`) and ``length_mimic``
       (:issue:`3296`).

    .. versionchanged:: 1.12.1

       Takes ``cut_by_length`` (:issue:`3871`).

    .. versionchanged:: 1.13.0

       Takes ``length_site`` in place of ``length_mimic``, a site of its
       package's ``mimic`` module rather than a function (:issue:`4356`).

    .. versionremoved:: 1.13.0

       The ``length_mimic`` keyword and property, with no alias; use the
       ``length_site`` keyword and :attr:`length_site` (:issue:`4356`).

    """

    @property
    def base_schema(self) -> 'Type[_TS]':
        """Base schema."""
        return self._base_schema

    @property
    def type_name(self) -> 'str':
        """Type name."""
        return self._type_name

    @property
    def registry(self) -> 'defaultdict[int | StdlibEnum | AenumEnum, Type[_TS]]':
        """Option registry."""
        return self._registry

    @property
    def eool(self) -> 'int | StdlibEnum | AenumEnum':
        """EOOL option."""
        return self._eool

    @property
    def option_padding(self) -> 'int':
        """Length of option padding data."""
        return self._option_padding

    @property
    def option_length(self) -> 'Optional[Callable[[_TS], int]]':
        """Octets an option takes as its Length declares them, if given.

        .. versionadded:: 1.10.0

        """
        return self._option_length

    @property
    def length_site(self) -> 'Optional[Site]':
        """Site whose verdict says what an engine does with an option whose Length disagrees with its fields, if given.

        .. versionadded:: 1.13.0

        """
        return self._length_site

    @property
    def cut_by_length(self) -> 'bool':
        """Whether an option the capture cuts after its Length is read within it.

        .. versionadded:: 1.12.1

        """
        return self._cut_by_length

    def __init__(self, length: 'int | Callable[[dict[str, Any]], int]' = lambda _: -1,
                 base_schema: 'Optional[Type[_TS]]' = None,
                 type_name: 'str' = 'type',
                 registry: 'Optional[defaultdict[int | StdlibEnum | AenumEnum, Type[_TS]]]' = None,
                 eool: 'Optional[int | StdlibEnum | AenumEnum]' = None,
                 callback: 'Callable[[Self, dict[str, Any]], None]' = lambda *_: None,
                 option_length: 'Optional[Callable[[_TS], int]]' = None,
                 length_site: 'Optional[Site]' = None,
                 cut_by_length: 'bool' = False) -> 'None':
        super().__init__(length, None, callback)
        #self._name = '<option>'
        self._eool = eool
        self._option_padding = 0
        self._option_length = option_length
        self._length_site = length_site
        self._cut_by_length = cut_by_length
        #: int: Octets of data past the area, as the enclosing schema has them.
        self._data_after = 0
        #: bool: Whether the data ends inside the area at a cut, as :meth:`unpack` reads it.
        self._capture_cut = False
        #: Optional[hold_warnings]: Block holding what the option being read warned of.
        self._held = None  # type: Optional[hold_warnings]

        if base_schema is None:
            raise FieldValueError('Field <option> has no base schema.')
        self._base_schema = base_schema

        if not hasattr(self._base_schema, type_name):
            raise FieldValueError(f'Field <option> has no type field "{type_name}".')
        self._type_name = type_name

        if registry is None:
            raise FieldValueError('Field <option> has no registry.')
        self._registry = registry

        # NOTE: Decided once here (see the docstring); each test falls back to the full unpack rather than
        # raising, so an unexpected base schema cannot turn a registration into an import-time failure.
        fields = getattr(self._base_schema, '__fields__', {})
        type_field = fields.get(type_name)

        #: Optional[FieldBase]: Base schema's type field, when reading it on its own
        #: is equivalent to unpacking the whole base schema to obtain it; otherwise
        #: :data:`None`, and :meth:`self.unpack <unpack>` unpacks the base schema.
        self._type_field = type_field if (
            isinstance(type_field, NumberField)
            and list(fields)[:1] == [type_name]
            and type_field._length_callback is None  # pylint: disable=protected-access
        ) else None

    def pack(self, value: 'Optional[bytes | list[_TS]]', packet: 'dict[str, Any]') -> 'bytes':
        """Pack field value into :obj:`bytes`.

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Packed field value.

        Given ``option_length``, an option holding a ``__remainder__``, octets
        its Length declares past its fields, is written with them after it,
        while it packs to the ``__remainder_offset__`` they were read at, as a
        nested schema's remainder is (:issue:`3236`).

        Raises:
            FieldValueError: If ``value`` is bytes-like, since :meth:`unpack`
                reads the field as a list of options.

        .. versionadded:: 1.10.0

        .. versionchanged:: 1.13.0

           A bytes-like value is refused, where it was written as its octets
           (:issue:`4256`).

        """
        if not isinstance(value, (list, tuple)) and as_octets(value) is not None:
            raise FieldValueError(f'Field {self.name} has invalid value: octets, not a list of options.')
        if self._option_length is None or not isinstance(value, (list, tuple)):
            return super().pack(value, packet)

        temp = []  # type: list[bytes]
        for item in value:
            octets = super().pack([item], packet)
            record = getattr(item, '__dict__', {})  # type: dict[str, Any]
            if record.get('__remainder__') and record.get('__remainder_offset__') == len(octets):
                octets += record['__remainder__']
            temp.append(octets)
        return b''.join(temp)

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> 'list[_TS]':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        Important:
            If the option list ended before the specified size limit,
            :attr:`self.option_padding <OptionField.option_padding>` is set
            to the remaining length, which :meth:`Schema.unpack
            <pcapkit.protocols.schema.Schema.unpack>` records in
            ``packet`` as ``__option_padding__`` so that the next fields can
            be aware of it.

            A ``__capture_cut__`` key in ``packet``, false, says that the data
            ends at the length the enclosing layer declares for it, so that an
            area the data ends inside runs past that length rather than being
            cut short by the capture, as
            :class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6` tells the extension
            headers it walks (:issue:`2694`). Absent, the data may end at a cut.

        Raises:
            FieldValueError: If an option consumes nothing from ``buffer``, since
                the loop below has then no way to get past it.
            ProtocolError: If an option that begins with octets present reads
                past the end of the data, unless the data ends inside the area,
                the option's fields fit it and :meth:`_accepts_cut` keeps it, or
                :meth:`_accepts_short_read` accepts it. Or if the area runs past
                the end of the data where ``packet`` gives ``__capture_cut__``
                as false, the data ending at the length the enclosing layer
                declares rather than at a cut. Or, given ``option_length``, as
                :meth:`_read_by_length` refuses an option's Length.

        Warns:
            ProtocolWarning: Given ``option_length``, if an option's Length
                disagrees with its fields, as :meth:`_read_by_length` reports.

        An option refused takes the warnings of its read with it, its refusal
        being the only signal; one kept hands them to an enclosing
        :class:`~pcapkit.utilities.warnings.hold_warnings` block that holds.

        .. versionchanged:: 1.5.0

           An option that begins with octets present and reads past the end of
           the data raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`,
           where it was parsed from zero-filled octets (:issue:`1325`).

        .. versionchanged:: 1.6.0

           Where the data ends inside the area, as a capture cut short leaves
           it, the list ends with the data, and an option it ends inside is
           kept if its fields fit the area, so :meth:`Schema.unpack
           <pcapkit.protocols.schema.Schema.unpack>` records the cut as
           a short read rather than either error being raised
           (:issue:`2694`). See :meth:`_accepts_cut`, and ``__capture_cut__``
           above.

        .. versionchanged:: 1.10.0

           Given ``option_length``, each option ends where its Length says,
           rather than where its fields end (:issue:`3236`), and is read within
           it, the data ending inside its fields or not (:issue:`3258`).

        .. versionchanged:: 1.12.1

           An option refused warns nothing before its refusal (:issue:`3791`).

        .. versionchanged:: 1.13.0

           Whether an option the data ends inside fits the area is told by the
           measure of its fields that :class:`LengthMismatch` takes
           (:issue:`4068`).

        """
        length = self._length
        if isinstance(buffer, bytes):
            file = io.BytesIO(buffer)  # type: IO[bytes]
        else:
            file = buffer

        # NOTE: ``len(data)`` measures the reported schema, not the octets read, so an option reading
        # nothing would spin forever; stream position bounds the loop (#431), ``start`` maps it to offsets.
        start = offset = file.tell()

        # make a copy of the ``packet`` dict so that we can include
        # parsed option schema in the ``packet`` dict
        new_packet = packet.copy()
        new_packet[self.name] = OrderedMultiDict()

        # NOTE: Reads only the type field, as ``Schema.unpack`` reads it, so no option is parsed twice and
        # ``code`` keeps its enum type; a None ``_type_field`` falls back to the full unpack.
        type_field = self._type_field

        # NOTE: An option reading short past its octets would rebuild zeros as values, so it is rejected
        # (#1325) unless a capture cut ends the data inside the area, read as a short read (#2694).
        if isinstance(buffer, bytes):
            present = len(buffer)
        else:
            try:
                present = file.seek(0, io.SEEK_END) - start
                file.seek(start, io.SEEK_SET)
            except (OSError, ValueError):  # a stream that cannot seek to its end counts as whole
                present = self._length
        short = present < self._length
        cut = short and packet.get('__capture_cut__', True)
        self._capture_cut = bool(cut)
        self._data_after = 0 if short else max(cast('int', packet.get('__length__', self._length)) - self._length, 0)
        tracker = file = _ShortReadTracker(file)  # type: ignore[assignment]

        temp = []  # type: list[_TS]
        while length > 0:
            tracker.short = False
            if type_field is None:
                # unpack option type using base schema
                meta = self._base_schema.unpack(file, length, packet)  # type: ignore[call-arg,misc,var-annotated]
                code = cast('int', meta[self._type_name])
                consumed = len(meta)
            else:
                # unpack option type using the base schema's type field. No cast
                # is needed here, unlike the branch above: the type field is known
                # to be a ``NumberField``, so ``unpack`` is already typed ``int``.
                field = type_field(packet)
                byte = file.read(field.length)
                code = field.unpack(byte, packet.copy())
                consumed = len(byte)

            # NOTE: A cut where this option would begin ends the list, the rest left as ``option_padding``
            # (#2694); with no cut the area runs past the data, and a 0 end-of-list code stops below.
            if not consumed and short and code != self._eool:
                if cut:
                    break
                raise ProtocolError(
                    f'Field {self.name} has an option area that runs past the end of '
                    f'the data: {self._length} octet(s) declared, with {present} present'
                )
            schema = self._registry[code]

            # rewind to the beginning of the option
            file.seek(-consumed, io.SEEK_CUR)

            # unpack option using option schema
            # NOTE: A refused option takes the warnings of its read with it, its refusal the only signal;
            # a kept one hands them on, for a trial parse to keep or drop (#3791).
            with hold_warnings(hand_on=True) as held:
                held.discard = True
                data = measured = schema.unpack(file, length, packet)  # type: ignore[call-arg,misc,var-annotated]
                if self._option_length is not None:
                    self._held = held
                    try:
                        data = self._read_by_length(tracker, data, schema, packet, offset, length,
                                                    f'{code!r} at offset {offset - start} of {self._length}')
                    finally:
                        self._held = None

                # NOTE: An option the cut lands inside stands if its fields, as its read measured them, fit the area
                # (#4068) and it read octets there (#2694); one reaching past the area runs past both (#1325).
                stands = (cut and self._fields_length(measured, packet, length) <= length and file.tell() > offset
                          and self._accepts_cut(data))
                refused = tracker.short and consumed > 0 and not stands and not self._accepts_short_read(data)
                held.discard = refused
            if refused:
                raise ProtocolError(
                    f'Field {self.name} has an option that runs past the end of '
                    f'the data: {code!r} at offset {offset - start} of '
                    f'{self._length}, with only {file.tell() - offset} octet(s) '
                    f'of it present'
                )
            new_packet[self.name].add(code, data)
            temp.append(data)

            # update length
            length -= len(data)
            if self._option_length is not None:
                length -= len(data.__dict__.get('__remainder__', b''))

            # check for EOOL
            if code == self._eool:
                break

            # NOTE: Checked after the end-of-list break, where an exhausted read decoding as a 0 end code ends
            # as padding; registries whose 0 is not that code (e.g. HOPOPT ``Pad1``) would otherwise spin.
            end = file.tell()
            if end <= offset:
                raise FieldValueError(
                    f'Field {self.name} has an option that consumed no data: '
                    f'{code!r} at offset {offset - start} of {self._length}, with '
                    f'{length} octet(s) of the option area left to parse'
                )
            offset = end

        self._option_padding = length
        return temp

    def _read_by_length(self, file: '_ShortReadTracker', option: '_TS', schema: 'Type[_TS]',
                        packet: 'dict[str, Any]', offset: 'int', length: 'int', where: 'str') -> '_TS':
        """Take the octets an option's Length declares, rather than those its fields read.

        Args:
            file: Stream the option was read from, just past its fields.
            option: Option just unpacked.
            schema: Schema it was unpacked with.
            packet: Packet data.
            offset: Stream position the option begins at.
            length: Octets of the area left from there.
            where: The option's code and offset, for a message.

        Returns:
            ``option``, holding the octets its Length declares past its fields as
            ``__remainder__``, or read again within the octets its Length declares
            inside them, as a short read, so that none is taken from the item
            after it. Where the data ends inside the fields, a Length read whole
            and ending inside the octets read is taken; one the data ends inside
            or before, which reads as the zeros it leaves, or one past the end, is
            the cut's, which :meth:`unpack` handles (:issue:`2727`,
            :issue:`3258`), but for one read whole past the end under
            ``cut_by_length``, which :meth:`_frame_cut` takes (:issue:`3871`).
            Under an engine that frames it by its fields, as the verdict at
            ``length_site`` tells, ``option`` as its fields read it, the
            next item read where they end (:issue:`3296`), and reported where
            that engine flags it (:issue:`3850`).

        Raises:
            ProtocolError: If the Length declares no octet, more than the area
                has left, or an end inside the fields declaring it, since nothing
                past the option can then be read where it begins; or, under an
                engine that frames it by its fields, if they run past the area. If
                it disagrees with the fields: where
                :meth:`_accepts_length_mismatch` refuses the option and no engine
                frames it by its fields, or, through
                :func:`~pcapkit.utilities.conformance.nonconforming`, on a
                construction or where the verdict at ``length_site`` refuses it.

        Warns:
            ProtocolWarning: If the Length disagrees with the fields, through
                :func:`~pcapkit.utilities.conformance.nonconforming`, unless
                the verdict at ``length_site`` accepts it. What the fields warned of, read
                past the area, is dropped with them once the option is read again
                within its Length; a field running past the Length inside the
                area warns still (:issue:`2749`).

        .. versionadded:: 1.10.0

        .. versionchanged:: 1.12.1

           Drops what the fields warned of past the area when the option is read
           again within its Length, and hands an option the capture cuts after
           it to :meth:`_frame_cut` under ``cut_by_length`` (:issue:`3871`).
           Reports an option framed by its fields where the engine flags it
           (:issue:`3850`).

        .. versionchanged:: 1.13.0

           Measures fields the data ends inside with the octets
           :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>` drops
           before a field after them (:issue:`4068`).

        """
        measure = cast('Callable[[_TS], int]', self._option_length)
        reads = _FieldReads(option)
        declared = measure(cast('_TS', reads))
        read = file.tell() - offset
        record = cut_at(option)
        if declared < 0:
            return option
        past = record is not None or file.short
        if past:
            # NOTE: The data ends inside the fields: a Length it leaves as zeros, or one past it, is the cut's
            # (#2727) but under ``cut_by_length`` (#3871); one read whole reads the option within it (#3258).
            if record is None or not self._read_before(option, reads.names, record[0]):
                return option
            if declared > read:
                if not self._cut_by_length:
                    return option
                return self._frame_cut(file, option, schema, packet, offset, length, where, declared)
        elif declared == read:
            return option

        message = (f'Field {self.name} has an option whose Length disagrees with its fields: {where} declares '
                   f'{declared} octet(s), ' + (f'more than its fields take ({read})' if declared > read
                                               else 'fewer than its fields take'))
        # NOTE: Past the area, the fields may read on into the data after it, as an engine reading the packet does.
        fields = max(read, self._fields_length(option, packet, length)) if past else read
        mismatch = self._length_mismatch(declared, fields, past and fields > read + self._data_after, length)

        # NOTE: An engine that frames the option by its fields reads the next one where they end, and a
        # rebuild writes the Length back through ``declared_octets`` (#3296).
        mimic = engine_verdict(self._length_site, option, mismatch)
        if mimic == Verdict.FIELDS or mimic == Verdict.FIELDS_FLAGGED:  # pylint: disable=consider-using-in
            if past:
                return option
            if read > length:
                raise ProtocolError(f'Field {self.name} has an option whose fields run past its area: '
                                    f'{where} reads {read} octet(s), with {length} left')
            option.__dict__['__fields_framed__'] = True
            if mimic == Verdict.FIELDS_FLAGGED:
                nonconforming(message)
            return option

        if not declared:
            raise ProtocolError(f'Field {self.name} has an option whose Length declares no octet: {where}')
        if declared > length:
            raise ProtocolError(
                f'Field {self.name} has an option whose Length runs past its area: '
                f'{where} declares {declared} octet(s), with {length} left'
            )
        if declared > read:
            if not self._accepts_length_mismatch(option):
                raise ProtocolError(message)
            option.__dict__['__remainder__'] = file.read(declared - read)
            option.__dict__['__remainder_offset__'] = read
            nonconforming(message, mimic=mimic)
            return option

        file.seek(offset, io.SEEK_SET)
        octets = file.read(declared)
        file.short = False

        # NOTE: Read as a cut at its Length, which the short read ``Schema.unpack`` records,
        # never through a clamped length callable (#2680).
        option = schema.unpack(octets, declared, carry_cut(dict(packet)))  # type: ignore[call-arg,misc]
        if measure(option) != declared:
            raise ProtocolError(f'Field {self.name} has an option whose Length ends inside its own header: '
                                f'{where} declares {declared} octet(s)')
        if not self._accepts_length_mismatch(option):
            raise ProtocolError(message)
        if fields > length:
            # NOTE: What the fields warned of past the area goes with them (#3871); a field running past the
            # Length inside it warns still (#2749, #3791).
            self._drop_held()
        nonconforming(message, mimic=mimic)
        return option

    def _frame_cut(self, file: '_ShortReadTracker', option: '_TS', schema: 'Type[_TS]',
                   packet: 'dict[str, Any]', offset: 'int', length: 'int', where: 'str', declared: 'int') -> '_TS':
        """Take the octets of an option the data ends inside, before the end its Length declares.

        Args:
            file: Stream the option was read from, at the end of the data.
            option: Option just unpacked, a short read whose Length was read whole.
            schema: Schema it was unpacked with.
            packet: Packet data.
            offset: Stream position the option begins at.
            length: Octets of the area left from there.
            where: The option's code and offset, for a message.
            declared: Octets its Length declares, more than the data holds.

        Returns:
            ``option`` as the cut leaves it (:issue:`2727`): where its fields
            take its Length as the zeros the cut left read them, or where
            :meth:`unpack` keeps no option the data ends inside. Under an engine
            framing it by its fields, as the verdict at ``length_site`` tells,
            ``option`` as they read it, marked ``__fields_framed__`` and reported as a
            whole option is (:issue:`3296`, :issue:`3850`). Otherwise, as a
            whole option is, ``option`` read again within its Length as a short
            read, holding an empty ``__remainder__`` so that its data keeps the
            octets read for a rebuild (:issue:`3871`). Either way the engine is
            told of the option as it would read the whole one, its fields running
            past the data only where they run past the area.

        Raises:
            ProtocolError: As :meth:`_read_by_length` refuses the whole option:
                if its Length runs past the area, or, where the octets read size
                its fields, if :meth:`_accepts_length_mismatch` refuses it or
                through :func:`~pcapkit.utilities.conformance.nonconforming`.

        Warns:
            ProtocolWarning: If the octets read size its fields, which then
                disagree with its Length, through
                :func:`~pcapkit.utilities.conformance.nonconforming`, unless
                the verdict at ``length_site`` accepts it; where a zero the cut left sizes
                one, nothing is known to disagree, and nothing is reported.

        .. versionadded:: 1.12.1

        """
        zeros = self._fields_length(option, packet, length)
        if zeros == declared or not self._capture_cut or not self._accepts_cut(option):
            return option

        fields = self._fields_sized(schema, packet, zeros)
        message = None  # type: Optional[str]
        mimic = None  # type: Optional[Verdict]
        if fields is not None:
            message = (f'Field {self.name} has an option whose Length disagrees with its fields: {where} declares '
                       f'{declared} octet(s), ' + (f'more than its fields take ({fields})' if declared > fields
                                                   else 'fewer than its fields take'))
            # NOTE: As an engine reads the whole option, its fields run past the data where they run past the
            # area, which the whole packet holds; and one framing it by them writes back what they read (#3296).
            mismatch = self._length_mismatch(declared, fields, fields > length + self._data_after, length)
            engine = engine_verdict(self._length_site, option, mismatch)
            if engine == Verdict.FIELDS or engine == Verdict.FIELDS_FLAGGED:  # pylint: disable=consider-using-in
                option.__dict__['__fields_framed__'] = True
                if engine == Verdict.FIELDS_FLAGGED:
                    nonconforming(message)
                return option
            mimic = engine
        if declared > length:
            raise ProtocolError(
                f'Field {self.name} has an option whose Length runs past its area: '
                f'{where} declares {declared} octet(s), with {length} left'
            )
        if message is not None and not self._accepts_length_mismatch(option):
            raise ProtocolError(message)

        file.seek(offset, io.SEEK_SET)
        octets = file.read(declared)
        option = schema.unpack(octets, declared, carry_cut(dict(packet)))  # type: ignore[call-arg,misc]
        option.__dict__['__remainder__'] = b''
        option.__dict__['__remainder_offset__'] = len(octets)
        # NOTE: Its Length, not its fields, takes the area, so the option the cut lands inside stands (#2694).
        packet['__length__'] = length - declared
        self._drop_held()
        if message is not None:
            nonconforming(message, mimic=mimic)
        return option

    @staticmethod
    def _fields_length(option: '_TS', packet: 'dict[str, Any]', length: 'int') -> 'int':
        """Octets an option's fields take, read or not, as :class:`LengthMismatch` counts them.

        Args:
            option: Option just unpacked.
            packet: Packet data its read left.
            length: Octets of the area left where it begins.

        Returns:
            The octets :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>`
            counted off ``length`` for its fields, and those it dropped past the
            cut, as the :class:`~pcapkit.corekit.schema.short_read.Cut` it
            records keeps them (:issue:`4068`).

        .. versionadded:: 1.13.0

        """
        record = cut_at(option)
        return length - cast('int', packet.get('__length__', length)) + (0 if record is None else record.dropped)

    @staticmethod
    def _fields_sized(schema: 'Type[_TS]', packet: 'dict[str, Any]', zeros: 'int') -> 'Optional[int]':
        """Octets an option's fields take, as the octets read before the data ends size them.

        Args:
            schema: Schema the option was unpacked with.
            packet: Packet data its read left, holding the values of its fields
                and the short read it records.
            zeros: Octets its fields took as the zeros the cut left read them.

        Returns:
            ``zeros``, where each field of ``schema`` is sized without a value
            read from the one the data ends inside on, a forward match included;
            :data:`None` where a size needs such a value, which the cut left as
            a zero, or is that of a list (:issue:`3871`).

        .. versionadded:: 1.12.1

        """
        record = cut_at(packet)
        names = list(schema.__fields__)
        if record is None or record.field not in names:
            return None
        hidden = names[names.index(record.field):]
        context = {key: value for key, value in packet.items() if key not in hidden}
        octets = 0
        try:
            for field in schema.__fields__.values():
                # NOTE: Absent where any condition wrapping it fails, as ``Schema.unpack`` reads it (#4400).
                inner = _present(field(context), context)
                if inner is None:
                    continue
                field = inner
                if isinstance(field, ForwardMatchField):
                    continue
                if isinstance(field, ListField) or field.length < 0:
                    return None
                octets += field.length
        except Exception:  # pylint: disable=broad-except
            return None
        return octets if octets == zeros else None

    def _drop_held(self) -> 'None':
        """Drop what the read of an option by its fields warned of, once it is read within its Length.

        The :class:`~pcapkit.utilities.warnings.hold_warnings` block :meth:`unpack`
        reads the option in is cleared, so that a field the read by its fields took
        past the area does not warn ``packet length < 0`` (:issue:`3871`).

        .. versionadded:: 1.12.1

        """
        if self._held is not None:
            self._held.clear()

    def _length_mismatch(self, declared: 'int', fields: 'int', past: 'bool', length: 'int') -> 'LengthMismatch':
        """How an option's Length disagrees with its fields, as ``length_site`` is asked of it.

        Args:
            declared: Octets its Length declares.
            fields: Octets its fields take, read or not.
            past: Whether the data ends before its fields do.
            length: Octets of the area left where it begins.

        Returns:
            The :class:`LengthMismatch`, ``left`` being ``length``. A list whose
            engines read its items within less of the area overrides this, as
            :class:`~pcapkit.protocols.transport.sctp.schema.NestedOptionField`
            does.

        .. versionadded:: 1.13.0

        """
        return LengthMismatch(declared, fields, past, self._length - length, length)

    @staticmethod
    def _read_before(option: '_TS', names: 'set[str]', cut: 'str') -> 'bool':
        """Whether the fields a Length is read off all come before the one the data ends inside.

        Args:
            option: Option just unpacked, a short read.
            names: Fields ``option_length`` read off ``option``.
            cut: Field the data ends inside, as the short read records it.

        Returns:
            Whether each of ``names`` is a field of ``option`` declared before
            ``cut``, so that the Length was read whole rather than as zeros
            (:issue:`3258`).

        .. versionadded:: 1.10.0

        """
        fields = list(option.__fields__)
        if cut not in fields:
            return False
        before = fields[:fields.index(cut)]
        return all(name in before for name in names)

    def _accepts_short_read(self, option: '_TS') -> 'bool':  # pylint: disable=unused-argument
        """Whether an option that read past the end of the data may stand.

        Args:
            option: Option just unpacked, which read short and ran past its area
                or past the data at the end of the area.

        Returns:
            :data:`False`, so that :meth:`unpack` refuses the option
            (:issue:`1325`): padding cut short may be content the option's own
            length declares, as a ``PadN`` option's is. A list whose items'
            lengths leave out their trailing padding may override this, as
            :class:`~pcapkit.protocols.transport.sctp.schema.PaddedOptionField`
            does; :meth:`Schema.pack <pcapkit.protocols.schema.Schema.pack>`
            then writes back only the octets read.

        """
        return False

    def _accepts_cut(self, option: '_TS') -> 'bool':  # pylint: disable=unused-argument
        """Whether an option the data ends inside, inside its area, may stand.

        Args:
            option: Option just unpacked, which read short where the data ends
                short of the area declared, and whose fields fit the area.

        Returns:
            Whether the list's :attr:`~pcapkit.corekit.fields.field.FieldBase.on_cut`
            is ``'keep'``, its default, so that :meth:`unpack` keeps the option, as
            the short read :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>`
            records (:issue:`2694`); ``'refuse'`` refuses it, as
            :class:`~pcapkit.protocols.misc.pcapng.schema.OptionAreaField`'s does to
            keep such an area as the octets captured.

        .. versionchanged:: 1.13.0

           Follows the list's ``on_cut``.

        """
        return self.on_cut == 'keep'

    def _accepts_length_mismatch(self, option: '_TS') -> 'bool':  # pylint: disable=unused-argument
        """Whether an option whose Length disagrees with its fields is read on.

        Args:
            option: Option just unpacked, whose Length, given ``option_length``,
                runs past its fields or ends inside them.

        Returns:
            :data:`True`, so that :meth:`_read_by_length` keeps the surplus or
            reads the option short, and reports it (:issue:`3236`). A list that
            keeps such an area as the octets captured instead may override this,
            as :class:`~pcapkit.protocols.misc.pcapng.schema.OptionAreaField`
            does. It is not asked of an option an engine frames by its fields,
            which its Length does not delimit (:issue:`3296`).

        .. versionadded:: 1.10.0

        """
        return True
