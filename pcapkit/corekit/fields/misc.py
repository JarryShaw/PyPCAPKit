# -*- coding: utf-8 -*-
"""miscellaneous field class"""

import io
from collections.abc import Mapping
from typing import TYPE_CHECKING, TypeVar, cast

from pcapkit.corekit.fields.field import FieldBase
from pcapkit.corekit.schema.octets import as_octets
from pcapkit.corekit.schema.short_read import carry_cut, cut_pending
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.utilities.exceptions import FieldError, NoDefaultValue
from pcapkit.utilities.warnings import RegistryWarning, hold_warnings, warn

__all__ = [
    'ConditionalField', 'PayloadField', 'SchemaField', 'RefusableSchemaField',
    'SwitchField', 'ForwardMatchField',
    'NoValueField',
    'nested_packet_context',
]

if TYPE_CHECKING:
    from typing import IO, Any, Callable, Literal, Optional, Self, Type

    from pcapkit.corekit.schema.value_rules import MustBeZero
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

_TC = TypeVar('_TC')
_TS = TypeVar('_TS', bound='Schema')
_TP = TypeVar('_TP', bound='ProtocolBase')
_TN = TypeVar('_TN', bound='NoValueType')
_TF = TypeVar('_TF', bound='FieldBase')

#: The attributes of the cut policy and the value rule a field was given itself; see
#: :class:`~pcapkit.corekit.fields.field.FieldBase`.
_POLICY = ('_on_cut', '_sized_by', '_refused', '_rule')


def _hand_on(wrapper: 'FieldBase', field: '_TF') -> '_TF':
    """Give the field a wrapper yields the cut policy and value rule the wrapper was given itself.

    Args:
        wrapper: The wrapping field, as declared.
        field: The field it yields, as just called.

    Returns:
        ``field``, or a copy of it holding that policy where it holds another.

    """
    given = vars(wrapper)
    own = {key: given[key] for key in _POLICY if key in given}
    if all(getattr(field, key) is value for key, value in own.items()):
        return field
    field = field.__copy__()
    vars(field).update(own)
    return field


class NoValueField(FieldBase[_TN]):
    """Schema field for no value type (or :obj:`None`)."""

    _default = NO_VALUE

    @property
    def template(self) -> 'str':
        """Field template."""
        return '0s'

    @property
    def length(self) -> 'int':
        """Field size."""
        return 0

    def pack(self, value: 'Optional[_TN]', packet: 'dict[str, Any]') -> 'bytes':
        """Pack field value into :obj:`bytes`.

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Packed field value.

        """
        return b''

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> '_TN':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        """
        return None  # type: ignore[return-value]


class ConditionalField(FieldBase[_TC]):
    """Conditional value for protocol fields.

    Args:
        field: Field instance.
        condition: Field condition function (this function should return a bool
            value and accept the current packet data as its only argument).

    .. versionchanged:: 1.13.0

       The cut policy and value rule it is given are handed to the field it
       yields; given none, it reports its field's, so a schema reads one policy
       at either level (:issue:`3890`, :issue:`4323`). A field it wraps in
       another :class:`ConditionalField` is absent wherever either condition
       fails (:issue:`4400`).

    """

    #: A value rule checks the field it wraps (:issue:`4323`).
    _checks_as = 'wrap'

    @property
    def name(self) -> 'str':
        """Field name."""
        return self._field.name

    @name.setter
    def name(self, value: 'str') -> 'None':
        """Set field name."""
        self._field.name = value

    @property
    def default(self) -> '_TC | NoValueType':
        """Field default value."""
        return self._field.default

    @default.setter
    def default(self, value: '_TC | NoValueType') -> 'None':
        """Set field default value."""
        self._field.default = value

    @default.deleter
    def default(self) -> 'None':
        """Delete field default value."""
        self._field.default = NO_VALUE

    @property
    def template(self) -> 'str':
        """Field template."""
        return self._field.template

    @property
    def length(self) -> 'int':
        """Field size."""
        return self._field.length

    @property
    def optional(self) -> 'bool':
        """Field is optional."""
        return True

    @property
    def on_cut(self) -> 'Literal["keep", "refuse"]':
        """What the field does with data ending inside it; its own policy, else its field's."""
        return vars(self).get('_on_cut', self._field.on_cut)

    @property
    def sized_by(self) -> 'Optional[str]':
        """The field whose value sizes this one; its own, else its field's."""
        return vars(self).get('_sized_by', self._field.sized_by)

    @property
    def refused(self) -> 'Optional[Callable[[Any, dict[str, Any]], bool]]':
        """Whether the layer refuses the value read; its own check, else its field's."""
        return vars(self).get('_refused', self._field.refused)

    @property
    def rule(self) -> 'Optional[MustBeZero]':
        """The value rule the field holds to; its own, else its field's."""
        return vars(self).get('_rule', self._field.rule)

    @property
    def field(self) -> 'FieldBase[_TC]':
        """Field instance."""
        return self._field

    def __init__(self, field: 'FieldBase[_TC]',  # pylint: disable=super-init-not-called
                 condition: 'Callable[[dict[str, Any]], bool]') -> 'None':
        self._field = field  # type: FieldBase[_TC]
        self._condition = condition

    def __call__(self, packet: 'dict[str, Any]') -> 'Self':
        """Update field attributes.

        Arguments:
            packet: Packet data.

        Returns:
            Updated field instance.

        This method will return a new instance of :class:`ConditionalField`
        instead of updating the current instance.

        """
        new_self = self.__copy__()
        if new_self._condition(packet):
            new_self._field = _hand_on(self, new_self._field(packet))
        return new_self

    def pre_process(self, value: '_TC', packet: 'dict[str, Any]') -> 'Any':  # pylint: disable=unused-argument
        """Process field value before construction (packing).

        Arguments:
            value: Field value.
            packet: Packet data.

        Returns:
            Processed field value.

        """
        return self._field.pre_process(value, packet)

    def pack(self, value: 'Optional[_TC]', packet: 'dict[str, Any]') -> 'bytes':
        """Pack field value into :obj:`bytes`.

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Packed field value.

        """
        if not self._condition(packet):
            return b''
        return self._field.pack(value, packet)

    def post_process(self, value: 'Any', packet: 'dict[str, Any]') -> '_TC':  # pylint: disable=unused-argument
        """Process field value after parsing (unpacking).

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Processed field value.

        """
        return self._field.post_process(value, packet)

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> '_TC':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        """
        if not self._condition(packet):
            return self._field.default  # type: ignore[return-value]
        return self._field.unpack(buffer, packet)

    def test(self, packet: 'dict[str, Any]') -> 'bool':
        """Test field condition.

        Arguments:
            packet: Current packet.

        Returns:
            bool: Test result.

        """
        return self._condition(packet)


class PayloadField(FieldBase[_TP]):
    """Payload value for protocol fields.

    Args:
        length: Field size (in bytes); if a callable is given, it should return
            an integer value and accept the current packet as its only argument.
        default: Field default value.
        protocol: Payload protocol, as a class or as a registered protocol name;
            see :meth:`the property setter <PayloadField.protocol>`, through
            which this argument is resolved.
        callback: Callback function to be called upon
            :meth:`self.__call__ <pcapkit.corekit.fields.field.FieldBase.__call__>`.

    """

    @property
    def template(self) -> 'str':
        """Field template."""
        return self._template

    @property
    def length(self) -> 'int':
        """Field size."""
        return self._length

    @property
    def optional(self) -> 'bool':
        """Field is optional."""
        return True

    @property
    def protocol(self) -> 'Type[_TP]':
        """Payload protocol."""
        if self._protocol is None:
            from pcapkit.protocols.misc.raw.protocol import Raw  # pylint: disable=import-outside-toplevel # isort:skip
            return Raw
        return self._protocol

    @protocol.setter
    def protocol(self, protocol: 'Type[_TP] | str') -> 'None':
        """Set payload protocol.

        Arguments:
            protocol: Payload protocol. A :obj:`str` is resolved with
                :meth:`ProtocolBase.get_protocol
                <pcapkit.protocols.protocol.ProtocolBase.get_protocol>`,
                case-insensitively, and an unresolved name leaves the payload as
                :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

        Warns:
            pcapkit.utilities.warnings.RegistryWarning: If ``protocol`` names a
                protocol the registry does not hold.

        """
        if isinstance(protocol, str):
            from pcapkit.protocols.protocol import \
                ProtocolBase  # pylint: disable=import-outside-toplevel

            # NOTE: The getter upper-cases the name, so any case resolves rather than missing into None, which
            # reads as ``Raw`` and would turn ``protocol='http'`` silently raw (#787).
            resolved = ProtocolBase.get_protocol(protocol)

            # NOTE: A miss here is a mistake in source, not traffic, so it warns; it does not raise, since
            # the None fallback is legitimate and the field has always accepted the lenient spelling.
            if resolved is None:
                warn(f'unregistered payload protocol: {protocol!r}', RegistryWarning)

            protocol = cast('Type[_TP]', resolved)
        self._protocol = protocol

    def __init__(self, length: 'int | Callable[[dict[str, Any]], int]' = lambda _: -1,
                 default: '_TP | NoValueType | bytes' = NO_VALUE,
                 protocol: 'Optional[Type[_TP] | str]' = None,
                 callback: 'Callable[[Self, dict[str, Any]], None]' = lambda *_: None) -> 'None':
        if not hasattr(self, '_name'):
            self._name = f'<{type(self).__name__[:-5].lower()}>'

        self._default = default  # type: ignore[assignment]

        # NOTE: Through the property, so a name given here resolves as one assigned later does (#787); the
        # lookup stays in its ``str`` branch, so a schema class body never imports a mid-import package.
        self.protocol = protocol  # type: ignore[assignment]

        self._callback = callback

        self._length_callback = None
        if not isinstance(length, int):
            self._length_callback, length = length, -1
        self._length = length
        self._template = f'{self._length}s' if self._length >= 0 else '1024s'  # use a reasonable default

    def __call__(self, packet: 'dict[str, Any]') -> 'Self':
        """Update field attributes.

        Args:
            packet: Packet data.

        Returns:
            Updated field instance.

        This method will return a new instance of :class:`PayloadField`
        instead of updating the current instance.

        """
        new_self = self.__copy__()
        new_self._callback(new_self, packet)
        if new_self._length_callback is not None:
            new_self._length = new_self._length_callback(packet)
            new_self._template = f'{new_self._length}s'
        return new_self

    def pack(self, value: 'Optional[_TP | Schema | bytes]', packet: 'dict[str, Any]') -> 'bytes':
        """Pack field value into :obj:`bytes`.

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Packed field value; a bytes-like ``value`` packs as its octets, as
            :func:`~pcapkit.corekit.schema.octets.as_octets` reads them.

        .. versionchanged:: 1.13.0

           Any bytes-like ``value`` packs as its octets, where one other than
           :obj:`bytes` raised :exc:`AttributeError` (:issue:`4215`).

        """
        if value is None:
            if self._default is NO_VALUE:
                raise NoDefaultValue(f'Field {self.name} has no default value.')
            value = cast('_TP', self._default)

        from pcapkit.protocols.schema import Schema  # pylint: disable=import-outside-toplevel
        octets = as_octets(value)
        if octets is not None:
            return octets
        if isinstance(value, Schema):
            return value.pack()
        return value.data  # type: ignore[union-attr]

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> '_TP':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        """
        if self._protocol is None:
            if isinstance(buffer, bytes):
                return cast('_TP', buffer)
            return cast('_TP', buffer.read())

        if isinstance(buffer, bytes):
            file = io.BytesIO(buffer)  # type: IO[bytes]
        else:
            file = buffer

        length = self._length if self._length > 0 else None
        return self._protocol(file, length)  # type: ignore[abstract]


class SwitchField(FieldBase[_TC]):
    """Conditional type-switching field for protocol schema.

    Args:
        selector: Callable function to select field type, which should accept
            the current packet as its only argument and return a field instance.

    .. versionchanged:: 1.13.0

       Its cut policy is its own, as the fields it selects are chosen per packet
       and so are not part of a schema's declaration; it is handed to the field
       it selects (:issue:`3890`).

    """

    #: A value rule is refused on it and on the fields it selects, as
    #: :func:`~pcapkit.corekit.schema.value_rules.check_rules` checks no field a
    #: selection yields (:issue:`4323`).
    _checks_as = 'select'

    @property
    def name(self) -> 'str':
        """Field name."""
        return self._field.name

    @name.setter
    def name(self, value: 'str') -> 'None':
        """Set field name."""
        self._field.name = value

    @property
    def default(self) -> '_TC | NoValueType':
        """Field default value."""
        return self._field.default

    @default.setter
    def default(self, value: '_TC | NoValueType') -> 'None':
        """Set field default value."""
        self._field.default = value

    @default.deleter
    def default(self) -> 'None':
        """Delete field default value."""
        self._field.default = NO_VALUE

    @property
    def template(self) -> 'str':
        """Field template."""
        return self._field.template

    @property
    def length(self) -> 'int':
        """Field size."""
        return self._field.length

    @property
    def optional(self) -> 'bool':
        """Field is optional."""
        return True

    @property
    def field(self) -> 'FieldBase[_TC]':
        """Field instance."""
        return self._field

    def __init__(self, selector: 'Callable[[dict[str, Any]], FieldBase[_TC]]' = lambda _: NoValueField()) -> 'None':
        #self._name = '<switch>'
        self._field = cast('FieldBase[_TC]', NoValueField())
        self._selector = selector

    def __call__(self, packet: 'dict[str, Any]') -> 'SwitchField[_TC]':
        """Call field.

        Args:
            packet: Packet data.

        Returns:
            New field instance.

        This method will return a new instance of :class:`SwitchField`
        instead of updating the current instance.

        Raises:
            TypeError: If the field selected declares a value rule, which
                :func:`~pcapkit.corekit.schema.value_rules.check_rules` would not
                check (:issue:`4323`).

        """
        new_self = self.__copy__()
        selected = new_self._selector(packet)(packet)
        if selected.rule is not None:
            raise TypeError(f'{type(self).__name__}: the {type(selected).__name__} it selects '
                            'declares a value rule, which no selection holds')
        new_self._field = _hand_on(self, selected)
        new_self._field.name = self.name
        return new_self

    def pre_process(self, value: '_TC', packet: 'dict[str, Any]') -> 'Any':  # pylint: disable=unused-argument
        """Process field value before construction (packing).

        Arguments:
            value: Field value.
            packet: Packet data.

        Returns:
            Processed field value.

        """
        if self._field is None:
            return NO_VALUE  # type: ignore[unreachable]
        return self._field.pre_process(value, packet)

    def pack(self, value: 'Optional[_TC]', packet: 'dict[str, Any]') -> 'bytes':
        """Pack field value into :obj:`bytes`.

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Packed field value.

        """
        if self._field is None:
            return b''  # type: ignore[unreachable]
        return self._field.pack(value, packet)

    def post_process(self, value: 'Any', packet: 'dict[str, Any]') -> '_TC':  # pylint: disable=unused-argument
        """Process field value after parsing (unpacking).

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Processed field value.

        """
        if self._field is None:
            return NO_VALUE  # type: ignore[unreachable]
        return self._field.post_process(value, packet)

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> '_TC':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        """
        if self._field is None:
            return None  # type: ignore[unreachable]
        return self._field.unpack(buffer, packet)


def _merge_packet(packet: 'dict[str, Any]', own: 'dict[str, Any]') -> 'None':
    """Merge a :class:`SchemaField`'s own packet keys into ``packet``.

    Args:
        packet: The enclosing schema's packet data, updated in place.
        own: The field's own packet keys.

    A pending record :func:`~pcapkit.corekit.schema.short_read.carry_cut` left in
    ``own`` is carried onto ``packet`` through it, keeping the record ``packet``
    holds for the callbacks reading it as ``__packet__``.

    """
    if cut_pending(own):
        packet.update((key, value) for key, value in own.items() if key != '__short_read__')
        carry_cut(packet)
    else:
        packet.update(own)


def nested_packet_context(packet: 'dict[str, Any]') -> 'dict[str, Any]':
    """Build the packet context handed to a nested schema's field callbacks.

    Args:
        packet: The enclosing schema's own packet data.

    Returns:
        A plain :class:`dict` holding a shallow copy of ``packet``'s own names,
        plus the reserved ``__packet__`` key bound to ``packet`` itself.

    Notes:
        A nested schema's field callbacks are written exactly like a top-level
        schema's -- ``length=lambda pkt: pkt['length']`` -- so a name the
        nested schema does not itself declare has to resolve to the enclosing
        schema's value rather than raise :exc:`KeyError`. Copying the
        enclosing names in is what gives that, with no lookup protocol to
        implement: every mapping operation is :class:`dict`'s own, so
        ``pkt[key]``, ``key in pkt``, :meth:`~dict.get`,
        :meth:`~dict.setdefault`, :meth:`~dict.pop`, ``==``, iteration and
        ``dict(**pkt)`` all behave exactly as a caller reading the code would
        expect, and none of them needs an override.

        The enclosing schema is also reachable *unconditionally* under the
        reserved ``__packet__`` key, for a callback that needs to name the
        outer schema specifically rather than whichever schema happens to
        declare a given field -- see
        :func:`pcapkit.corekit.schema.byteorder.packet_byteorder` and
        :meth:`~pcapkit.protocols.misc.pcapng.schema.BlockType.post_process`
        for why that distinction matters; both hand-roll this exact fallback
        themselves rather than route through this function.

        Nothing written through the returned mapping reaches ``packet``,
        because the returned mapping *is* a copy: a nested schema can set --
        or shadow -- a name also declared by the enclosing schema without the
        write ever touching the enclosing schema's own data, and without the
        write silently disappearing either. That matters concretely rather
        than hypothetically:
        :class:`~pcapkit.corekit.cga.schema.CGAExtension` declares
        its own ``length`` while the option enclosing it declares ``length``
        too, so handing a nested schema the enclosing mapping itself would let
        the inner ``length`` overwrite the outer one mid-pack.

        Its being a copy rather than a live view has consequences, each
        deliberate and none reached by any call site in this package. A name
        deleted from the returned mapping is simply gone, rather than
        reverting to the enclosing schema's value. And the copy is taken when
        this function is called, so a later mutation of ``packet`` is not
        observed through it -- ``__packet__`` remains bound to the live
        enclosing mapping for any callback that needs the current value.

        No dedicated class and no :class:`~collections.ChainMap`. A plain
        :class:`dict` satisfies every ``packet: 'dict[str, Any]'`` annotation
        on the rest of the field classes natively, so no :func:`~typing.cast`
        is needed at the call site, and it cannot interact with
        :class:`~abc.ABCMeta` at all because :class:`dict` is not an
        :class:`~abc.ABCMeta`-based class. That also settles a suspicion,
        raised on :issue:`439`, that a :class:`~collections.ChainMap` here
        would corrupt the :class:`~abc.ABCMeta` cache :class:`Schema
        <pcapkit.protocols.schema.Schema>` subclasses shared on CPython
        <= 3.10. The suspicion is *probably* wrong, and this code cannot
        test it: the cache keys on the **exact type queried**, so asking about a
        :class:`~collections.ChainMap` instance caches lookups for
        :class:`~collections.ChainMap` and not for :class:`dict`, the poisoning
        observed in :issue:`439` came from ordinary code asking
        :func:`isinstance` about a plain :class:`dict`, and :issue:`439` is
        fixed directly -- every :class:`~pcapkit.protocols.schema.Schema` subclass gets its own
        ``_abc_impl``. Against that, on CPython 3.10 choosing between a
        ``ChainMap`` and a plain literal here was observed to flip
        ``test_pcapng_remaining_constructor_branches_and_custom_dispatch``
        between passing and failing, in both directions; the likeliest reading
        is that the choice changes which types flow through unrelated
        :func:`isinstance` calls rather than causing the corruption. It does
        not affect correctness either way.

    """
    return {**packet, '__packet__': packet}


class SchemaField(FieldBase[_TS]):
    """Schema field for protocol schema.

    Args:
        length: Field size (in bytes); if a callable is given, it should return
            an integer value and accept the current packet as its only argument.
        schema: Field schema.
        default: Default value for field.
        packet: Optional packet data for unpacking and/or packing purposes.
        callback: Callback function to process field value, which should accept
            the current field and the current packet as its arguments.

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
    def schema(self) -> 'Type[_TS]':
        """Field schema."""
        return self._schema

    def __init__(self, length: 'int | Callable[[dict[str, Any]], int]' = lambda _: -1,
                 schema: 'Optional[Type[_TS]]' = None,
                 default: '_TS | NoValueType | bytes' = NO_VALUE,
                 packet: 'Optional[dict[str, Any]]' = None,
                 callback: 'Callable[[Self, dict[str, Any]], None]' = lambda *_: None) -> 'None':
        if not hasattr(self, '_name'):
            self._name = f'<{type(self).__name__[:-5].lower()}>'

        self._callback = callback

        if packet is None:
            packet = {}
        self._packet = packet

        if schema is None:
            raise FieldError('Schema field must have a schema.')
        self._schema = schema

        octets = as_octets(default)
        if octets is not None:
            default = cast('_TS', schema.unpack(octets))  # type: ignore[call-arg,misc]
        self._default = cast('_TS | NoValueType', default)

        self._length_callback = None
        if not isinstance(length, int):
            self._length_callback, length = length, -1
        self._length = length
        self._template = f'{self._length}s' if self._length >= 0 else '1024s'  # use a reasonable default

    def __call__(self, packet: 'dict[str, Any]') -> 'Self':
        """Update field attributes.

        Args:
            packet: Packet data.

        Returns:
            New field instance.

        This method will return a new instance of :class:`SchemaField`
        instead of updating the current instance.

        """
        new_self = self.__copy__()
        new_self._callback(new_self, packet)
        if new_self._length_callback is not None:
            new_self._length = new_self._length_callback(packet)
            new_self._template = f'{new_self._length}s' if new_self._length >= 0 else '1024s'  # use a reasonable default
        return new_self

    def pack(self, value: 'Optional[_TS | bytes]', packet: 'dict[str, Any]') -> 'bytes':
        """Pack field value into :obj:`bytes`.

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Packed field value.

        Notes:
            ``packet`` is reachable from the nested schema's own field
            callbacks both under a ``__packet__`` key and, for a name the
            nested schema does not itself declare, directly -- see
            :func:`~pcapkit.corekit.fields.misc.nested_packet_context`.

            A bytes-like ``value`` packs as its octets, as
            :func:`~pcapkit.corekit.schema.octets.as_octets` reads them.

        .. versionchanged:: 1.13.0

           Any bytes-like ``value`` packs as its octets, where one other than
           :obj:`bytes` raised :exc:`AttributeError` (:issue:`4215`).

        """
        if value is None:
            if self._default is NO_VALUE:
                raise NoDefaultValue(f'Field {self.name} has no default value.')
            value = cast('_TS', self._default)

        # NOTE: ``Schema.to_dict`` flattens a nested schema to a mapping, so one rebuilt through
        # ``from_dict`` hands it back here to become the declared schema before packing.
        from pcapkit.protocols.schema import Schema  # pylint: disable=import-outside-toplevel
        if not isinstance(value, Schema):
            octets = as_octets(value)
            if octets is not None:
                return octets
            if isinstance(value, Mapping):
                value = self._schema.from_dict(value)

        _merge_packet(packet, self._packet)
        return cast('_TS', value).pack(nested_packet_context(packet))

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> '_TS':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        Notes:
            ``packet`` is reachable from the nested schema's own field
            callbacks both under a ``__packet__`` key and, for a name the
            nested schema does not itself declare, directly -- see
            :func:`~pcapkit.corekit.fields.misc.nested_packet_context`.

        """
        if isinstance(buffer, bytes):
            file = io.BytesIO(buffer)  # type: IO[bytes]
        else:
            file = buffer

        # NOTE: A negative length sizes the nested schema by what remains in ``file``; it is measured here, as
        # ``prepare`` would read a zero remainder as end of stream rather than a truncated item.
        length = self.length
        if length < 0:
            current = file.tell()
            length = file.seek(0, io.SEEK_END) - current
            file.seek(current)

        _merge_packet(packet, self._packet)
        return cast('_TS', self._schema.unpack(file, length,  # type: ignore[call-arg,misc]
                                                nested_packet_context(packet)))


class RefusableSchemaField(SchemaField[_TS]):
    """Schema field for a body its layer may refuse once read.

    Args:
        length: Field size (in bytes); if a callable is given, it should return
            an integer value and accept the current packet as its only argument.
        schema: Field schema.
        default: Default value for field.
        packet: Optional packet data for unpacking and/or packing purposes.
        callback: Callback function to process field value, which should accept
            the current field and the current packet as its arguments.
        refused: Whether the layer refuses the field value read, which should
            accept that value and the current packet as its arguments.

    :meth:`unpack` holds the warnings of the read: a value ``refused`` is true
    of, or a read that raises, takes them with it, the refusal being the only
    signal (:issue:`3798`); a value kept reports them, or hands them on to an
    enclosing :class:`~pcapkit.utilities.warnings.hold_warnings` block that
    holds, as an option does (:issue:`3791`).

    .. versionadded:: 1.13.0

    """

    #: Whether a read that raises takes its warnings with it.
    _discard_raised = True

    def __init__(self, length: 'int | Callable[[dict[str, Any]], int]' = lambda _: -1,
                 schema: 'Optional[Type[_TS]]' = None,
                 default: '_TS | NoValueType | bytes' = NO_VALUE,
                 packet: 'Optional[dict[str, Any]]' = None,
                 callback: 'Callable[[Self, dict[str, Any]], None]' = lambda *_: None, *,
                 refused: 'Callable[[_TS, dict[str, Any]], bool]') -> 'None':
        super().__init__(length, schema, default, packet, callback)
        self._refused = refused

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> '_TS':
        """Unpack field value from :obj:`bytes`, holding the warnings of the read.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        """
        with hold_warnings(hand_on=True) as held:
            held.discard = self._discard_raised
            value = super().unpack(buffer, packet)
            held.discard = self._refused(value, packet)
        return value


class ForwardMatchField(FieldBase[_TC]):
    """Schema field for non-capturing forward matching.

    Args:
        field: Field to forward match.

    Raises:
        TypeError: If ``field`` declares a value rule, which
            :func:`~pcapkit.corekit.schema.value_rules.check_rules` would not
            check (:issue:`4323`).

    """

    #: A value rule is refused on it and on the field it matches, as
    #: :func:`~pcapkit.corekit.schema.value_rules.check_rules` checks no field a
    #: selection yields (:issue:`4323`).
    _checks_as = 'select'

    @property
    def name(self) -> 'str':
        """Field name."""
        return self._field.name

    @name.setter
    def name(self, value: 'str') -> 'None':
        """Set field name."""
        self._field.name = value

    @property
    def default(self) -> '_TC | NoValueType':
        """Field default value."""
        return self._field.default

    @default.setter
    def default(self, value: '_TC | NoValueType') -> 'None':
        """Set field default value."""
        self._field.default = value

    @default.deleter
    def default(self) -> 'None':
        """Delete field default value."""
        self._field.default = NO_VALUE

    @property
    def template(self) -> 'str':
        """Field template."""
        return self._field.template

    @property
    def length(self) -> 'int':
        """Field size."""
        return self._field.length

    @property
    def optional(self) -> 'bool':
        """Field is optional."""
        return True

    @property
    def field(self) -> 'FieldBase[_TC]':
        """Field instance."""
        return self._field

    def __init__(self, field: 'FieldBase[_TC]') -> 'None':
        #self._name = '<forward_match>'
        if field.rule is not None:
            raise TypeError(f'{type(self).__name__}: {type(field).__name__} declares a value rule, '
                            'which no selection holds')
        self._field = field

    def __call__(self, packet: 'dict[str, Any]') -> 'Self':
        """Update field attributes.

        Arguments:
            packet: Packet data.

        Returns:
            Updated field instance.

        This method will return a new instance of :class:`ForwardMatchField`
        instead of updating the current instance.

        """
        new_self = self.__copy__()
        new_self._field = new_self._field(packet)
        return new_self

    def pack(self, value: 'Optional[_TC]', packet: 'dict[str, Any]') -> 'bytes':
        """Pack field value into :obj:`bytes`.

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Packed field value.

        """
        return b''

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> '_TC':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        """
        return self._field.unpack(buffer, packet)
