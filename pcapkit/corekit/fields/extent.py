# -*- coding: utf-8 -*-
"""declared extent field class"""

from typing import TYPE_CHECKING, NamedTuple, cast

from aenum import StrEnum

from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.fields.collections import OptionField
from pcapkit.corekit.fields.misc import (ConditionalField, ForwardMatchField, PayloadField,
                                         SwitchField)
from pcapkit.utilities.exceptions import SchemaError

if TYPE_CHECKING:
    from typing import Callable, Literal, Optional, Type

    from pcapkit.corekit.fields.field import FieldBase
    from pcapkit.protocols.schema import Schema

__all__ = ['Covers', 'Extent', 'TrailerBlock']


class Covers(EnumLookup, StrEnum):
    """What the Length field of an :class:`Extent` counts.

    Built on :class:`~pcapkit.corekit.enum.EnumLookup`, as every non-registry
    enumeration is.

    .. versionadded:: 1.13.0

    """

    #: The header and its payload, which leaves only the payload sized by it.
    PACKET = 'packet'
    #: The fields after it, each sized by it.
    PAYLOAD = 'payload'
    #: The rest of the packet after a fixed header, which leaves only the payload
    #: sized by it.
    REST = 'rest'


class TrailerBlock(NamedTuple):
    """A block a specification places in a trailer, as an :class:`Extent` declares it.

    An extent's blocks are tried in the order given, the specification's, each
    from where the last one present ended; :func:`~pcapkit.corekit.schema.extent.placed`
    adds them up and clamps the sum to the octets captured.

    .. versionadded:: 1.13.0

    """

    #: What the block is, for a dissector of it to key on.
    name: 'str'
    #: Whether the block is present, given the schema.
    when: 'Callable[[Schema], bool]'
    #: Its octets, or how many, given the schema and the trailer from its start.
    size: 'int | Callable[[Schema, bytes], int]'


class Extent:
    """The extent a schema's Length field declares, and the trailer past it.

    Assigned to the schema's trailer in its class body, after the fields the
    Length counts, it puts a :class:`~pcapkit.corekit.fields.misc.PayloadField`
    there, which takes the octets the message leaves and packs them as given,
    and sets the :attr:`~pcapkit.corekit.fields.field.FieldBase.sized_by` of the
    fields the Length sizes to it. The schema holds it as ``__extent__``.
    :class:`~pcapkit.protocols.schema.SchemaMeta` refuses, with
    :exc:`~pcapkit.utilities.exceptions.SchemaError`, a second extent, its own
    or a base's, an extent already bound in another schema, a missing Length
    field, and a Length counting nothing or a field sized by another. A field
    a base declares is copied before it is sized, so the base keeps its own.

    Args:
        field: Name of the Length field, which counts octets.
        covers: What the Length counts, a :class:`Covers` member or its value:
            :attr:`Covers.PACKET`, the header and its payload, which leaves
            only the payload sized by it; :attr:`Covers.PAYLOAD`, the fields
            after it, each sized by it; or :attr:`Covers.REST`, the rest of the
            packet after a fixed header, which leaves only the payload sized by
            it.
        minimum: Fewest octets the Length declares; the header for
            :attr:`Covers.PACKET`.
        trailing: The :class:`TrailerBlock` records a specification places
            in the trailer, in its order. Octets past them warn as
            :func:`~pcapkit.corekit.schema.extent.keep_trailer` says.

    Raises:
        TypeError: If ``field`` or ``covers`` is not a :obj:`str`, ``minimum``
            not an :obj:`int`, or ``trailing`` not a :obj:`tuple` of
            :class:`TrailerBlock` records.
        ValueError: If ``covers`` is no value of :class:`Covers`, or
            ``minimum`` is negative.

    .. versionadded:: 1.13.0

    """

    __slots__ = ('field', 'covers', 'minimum', 'trailing', 'name', 'owner', 'origin')

    if TYPE_CHECKING:
        #: Name of the Length field.
        field: 'str'
        #: What the Length counts.
        covers: 'Covers'
        #: Fewest octets the Length declares.
        minimum: 'int'
        #: The blocks a specification places in the trailer, in its order.
        trailing: 'tuple[TrailerBlock, ...]'
        #: Name of the trailer field, set as the schema class is created.
        name: 'str'
        #: The schema class it is declared in, or :data:`None` before that.
        owner: 'Optional[Type[Schema]]'
        #: Offset of the first octet the Length counts, set as the schema class is
        #: created: 0 where it counts the packet, and :data:`None` where a field
        #: before those it counts varies in length.
        origin: 'Optional[int]'

    def __init__(self, field: 'str', covers: 'Covers | Literal["packet", "payload", "rest"]',
                 minimum: 'int', trailing: 'tuple[TrailerBlock, ...]' = ()) -> 'None':
        if not isinstance(field, str):
            raise TypeError(f'Extent: field must be a str, not {field!r}')
        if not isinstance(covers, str):
            raise TypeError(f'Extent: covers must be a Covers or a str, not {covers!r}')
        try:
            member = Covers(covers)
        except ValueError:
            raise ValueError(f'Extent: covers must be packet, payload or rest, not {covers!r}') from None
        if not isinstance(minimum, int) or isinstance(minimum, bool):
            raise TypeError(f'Extent: minimum must be an int, not {minimum!r}')
        if minimum < 0:
            raise ValueError(f'Extent: minimum must not be negative, not {minimum!r}')
        if not isinstance(trailing, tuple) or not all(isinstance(block, TrailerBlock) for block in trailing):
            raise TypeError(f'Extent: trailing must be a tuple of TrailerBlock, not {trailing!r}')
        self.field = field
        self.covers = member
        self.minimum = minimum
        self.trailing = trailing
        self.owner = None

    def __repr__(self) -> 'str':
        return f'Extent({self.field!r}, {self.covers.value!r}, {self.minimum!r})'

    def __set_name__(self, owner: 'Type[Schema]', name: 'str') -> 'None':
        """Put the trailer field in the schema where the extent is declared.

        An extent already declared in another schema is left as it is, for
        :meth:`_bind` to refuse, since Python 3.11 wraps an error raised here.

        Args:
            owner: The schema class being created.
            name: Name of the trailer field.

        """
        if self.owner is not None:
            return
        self.owner = owner
        self.name = name
        trailer = PayloadField(default=b'')  # type: PayloadField[bytes]
        trailer.__set_name__(owner, name)
        setattr(owner, name, trailer)

    def _bind(self, owner: 'Type[Schema]') -> 'None':
        """Size the fields the Length counts by it, once the schema class exists.

        Args:
            owner: The schema class just created.

        Raises:
            SchemaError: If the extent is declared in another schema, a base of
                the schema declares one, the schema has no field ``field``, the
                Length counts no field after it, or one of those fields is sized
                by another.

        """
        if self.owner is not owner:
            raise SchemaError(f'{owner.__name__}: {self!r} is declared in {self.owner.__name__} already')
        inherited = getattr(owner, '__extent__', None)
        if inherited is not None:
            raise SchemaError(f'{owner.__name__}: a schema declares one extent, and a base declares {inherited!r}')
        fields = owner.__fields__
        if self.field not in fields:
            raise SchemaError(f'{owner.__name__}: no Length field {self.field!r} for the extent')

        names = list(fields)
        after = names[names.index(self.field) + 1:names.index(self.name)]
        sized = after if self.covers is Covers.PAYLOAD else [key for key in after if key == owner.__payload__]
        if not sized:
            raise SchemaError(f'{owner.__name__}: the extent of {self.field!r} counts no field after it')
        for key in sized:
            field = fields[key]
            if field.sized_by not in (None, self.field):
                raise SchemaError(f'{owner.__name__}: {key!r} is sized by {field.sized_by!r}')
            # NOTE: A base's field is shared, so it is copied, and the base keeps its own.
            if vars(owner).get(key) is not field:
                field = fields[key] = field.__copy__()
                setattr(owner, key, field)
            field._sized_by = self.field  # pylint: disable=protected-access
        before = [] if self.covers is Covers.PACKET else [fields[key] for key in names[:names.index(sized[0])]]
        widths = [_width(field) for field in before]
        self.origin = None if None in widths else sum(cast('list[int]', widths))
        owner.__extent__ = self  # type: ignore[attr-defined]


def _width(field: 'FieldBase') -> 'Optional[int]':
    """Octets a field takes from the data whatever the packet, or :data:`None` where they vary.

    No field class says whether its width is fixed: a wrapper hides its field's
    length callback, and a text field sized by one reports a placeholder width.
    So each wrapper is read as :meth:`~pcapkit.protocols.schema.Schema.unpack`
    reads it.

    Args:
        field: A field of the schema, as declared.

    """
    # NOTE: A forward match peeks, and the read rewinds over it.
    if isinstance(field, ForwardMatchField):
        return 0
    # NOTE: Present, chosen, or rewound to its end-of-list marker, per packet.
    if isinstance(field, (ConditionalField, OptionField, SwitchField)):
        return None
    if getattr(field, '_length_callback', None) is not None:
        return None
    length = field.length
    return length if length >= 0 else None
