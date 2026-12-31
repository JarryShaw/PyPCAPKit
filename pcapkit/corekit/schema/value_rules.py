# -*- coding: utf-8 -*-
"""value rules declared on fields"""

from typing import TYPE_CHECKING, NamedTuple

from pcapkit.utilities.conformance import report

if TYPE_CHECKING:
    from typing import Any, Callable, Mapping, Optional

    from pcapkit.corekit.fields.field import FieldBase
    from pcapkit.protocols.schema import Schema
    from pcapkit.utilities.conformance import ReportVerdict, Verdict

__all__ = ['MustBeZero', 'must_be_zero', 'check_rules']


class MustBeZero(NamedTuple):
    """Bits of a field a sender zeroes, a value rule :func:`must_be_zero` declares.

    .. versionadded:: 1.13.0

    """

    #: Subfields of a :class:`~pcapkit.corekit.fields.strings.BitField`, each
    #: reserved whole and reported alone; empty for a mask.
    keys: 'tuple[str, ...]'
    #: The reserved bits of the field's value, a
    #: :class:`~pcapkit.corekit.fields.strings.BitField`'s as packed,
    #: :obj:`bytes` masking its leading octets, or :data:`None` where the whole
    #: field is reserved.
    mask: 'Optional[int | bytes]'
    #: Whether the field is reserved, given the schema, or :data:`None` where it
    #: always is.
    where: 'Optional[Callable[[Mapping[str, Any]], bool]]'

    def bind(self, field: 'FieldBase') -> 'None':
        """Check the rule fits the field it is declared on.

        A :class:`~pcapkit.corekit.fields.misc.ConditionalField` is checked by the
        field it wraps, however deep. A rule fits a number, an IP address, a
        :class:`~pcapkit.corekit.fields.strings.BytesField` or a
        :class:`~pcapkit.corekit.fields.strings.BitField`; ``keys`` fits only the
        last, and a :obj:`bytes` mask only the last two.

        Args:
            field: The field, as :class:`~pcapkit.corekit.fields.field.FieldMeta`
                makes it.

        Raises:
            TypeError: If the field holds no value the rule can check, as an IP
                interface or a string does, or is a
                :class:`~pcapkit.corekit.fields.misc.SwitchField` or a
                :class:`~pcapkit.corekit.fields.misc.ForwardMatchField`, as
                :func:`check_rules` checks no field a selection yields.
            ValueError: If a key names no subfield of ``field``, or ``keys``
                is given for a field with none, or a :obj:`bytes` mask for one
                holding no octets.

        """
        kind = field._checks_as  # pylint: disable=protected-access
        while kind == 'wrap':
            field = field.field  # type: ignore[attr-defined]
            kind = field._checks_as  # pylint: disable=protected-access
        if kind == 'select':
            raise TypeError(f'must_be_zero: no rule under a {type(field).__name__}, '
                            'as check_rules checks no field a selection yields')
        if kind is None:
            raise TypeError(f'must_be_zero: {type(field).__name__} holds no value to check')
        if self.keys and kind != 'bits':
            raise ValueError(f'must_be_zero: {type(field).__name__} has no subfields {self.keys!r}')
        if isinstance(self.mask, bytes) and kind == 'int':
            raise ValueError(f'must_be_zero: {type(field).__name__} holds no octets for a bytes mask')
        namespace = getattr(field, '_namespace', {})
        missing = [key for key in self.keys if key not in namespace]
        if missing:
            raise ValueError(f'must_be_zero: no subfields {missing!r} in {sorted(namespace)!r}')

    def found(self, value: 'Any', field: 'FieldBase', packet: 'Mapping[str, Any]') -> 'dict[str, int]':
        """The reserved bits set in a value read, by the name each reports under.

        Args:
            value: The field's value, as its schema holds it.
            field: The field, which packs a
                :class:`~pcapkit.corekit.fields.strings.BitField`'s subfields
                back into the octets ``mask`` masks.
            packet: The schema, as the field packs with it.

        Returns:
            Each subfield of ``keys`` holding a nonzero value, or ``''`` for the
            field's own reserved bits where they are not all zero.

        """
        if self.keys:
            return {key: value[key] for key in self.keys if value.get(key)}
        if isinstance(value, dict):
            value = field.pre_process(value, packet)  # type: ignore[arg-type]
        mask = self.mask
        if isinstance(mask, bytes):
            value = bytes(value).ljust(len(mask), b'\x00')[:len(mask)]
            mask = int.from_bytes(mask, 'big')
        bits = int.from_bytes(value, 'big') if isinstance(value, (bytes, bytearray)) else int(value)
        if mask is not None:
            bits &= mask
        return {'': bits} if bits else {}


def must_be_zero(*keys: 'str', mask: 'Optional[int | bytes]' = None,
                 where: 'Optional[Callable[[Mapping[str, Any]], bool]]' = None) -> 'MustBeZero':
    """Declare reserved bits of a field, given to it as ``rule=``.

    A sender zeroes them, so one set breaks a value rule: a parse and a rebuild
    warn of it, and a fresh construction refuses it, as
    :func:`check_rules` reports it (:issue:`4323`).

    Args:
        *keys: Subfields of a :class:`~pcapkit.corekit.fields.strings.BitField`,
            each reserved whole.
        mask: The reserved bits of the field's value, a
            :class:`~pcapkit.corekit.fields.strings.BitField`'s as packed,
            :obj:`bytes` masking its leading octets; :data:`None` where the
            whole field is reserved.
        where: Whether the field is reserved, given the schema, for a field
            reserved only where another holds certain values.

    Returns:
        The rule.

    Raises:
        TypeError: If a key is not a :obj:`str`, ``mask`` neither an :obj:`int`
            nor :obj:`bytes`, or ``where`` not callable.
        ValueError: If both ``keys`` and ``mask`` are given, or ``mask`` is not
            positive.

    .. versionadded:: 1.13.0

    """
    if not all(isinstance(key, str) for key in keys):
        raise TypeError(f'must_be_zero: keys must be str, not {keys!r}')
    if mask is not None and (isinstance(mask, bool) or not isinstance(mask, (int, bytes))):
        raise TypeError(f'must_be_zero: mask must be int or bytes, not {type(mask).__name__}')
    if where is not None and not callable(where):
        raise TypeError(f'must_be_zero: where must be callable, not {type(where).__name__}')
    if keys and mask is not None:
        raise ValueError('must_be_zero: keys and mask are exclusive')
    if isinstance(mask, int) and mask <= 0 or isinstance(mask, bytes) and not any(mask):
        raise ValueError(f'must_be_zero: mask must be positive, not {mask!r}')
    return MustBeZero(keys, mask, where)


def _holds(field: 'FieldBase', schema: 'Schema') -> 'bool':
    """Whether the packet holds a field: each conditional field wrapping it holds on the schema's values.

    Args:
        field: The field, as the schema declares it.
        schema: The schema read or made.

    Returns:
        :data:`False` if a condition fails, else :data:`True`.

    """
    while field._checks_as == 'wrap':  # pylint: disable=protected-access
        if not field.test(schema):  # type: ignore[attr-defined]
            return False
        field = field.field  # type: ignore[attr-defined]
    return True


def check_rules(schema: 'Schema', *, alias: 'str', verdict: 'Optional[ReportVerdict | Verdict]' = None,
                tag: 'str' = '') -> 'None':
    """Report the reserved bits a schema's fields hold set, as their rules declare them.

    Each field of the schema's own declaration given ``rule=``
    :func:`must_be_zero` is checked where the packet holds it and its value is
    not :data:`None`, which packs as the field's default or as zeros. The packet
    does not hold one a :class:`~pcapkit.corekit.fields.misc.ConditionalField`
    wraps whose condition fails, tested on the schema's values as ``where`` is
    (:issue:`4392`). Each subfield or field holding a reserved bit set reports
    once, through
    :func:`~pcapkit.utilities.conformance.report`: a parse and a rebuild warn,
    reading on, and a fresh construction refuses, unless ``verdict`` is the
    engine's ``'accept'``, as :meth:`ICMP._check_reserved
    <pcapkit.protocols.internet.icmp.protocol.ICMP._check_reserved>` reports
    (:issue:`3886`, :issue:`4323`).

    Args:
        schema: The schema read, a construction's too.
        alias: The protocol's alias, which leads the report.
        verdict: What the engine mimicked does with a reserved bit set, as
            :func:`~pcapkit.utilities.conformance.engine_verdict` gives it.
        tag: What the report names before the field, as ``'[OptNo 2] '``.

    Raises:
        ProtocolError: As :func:`~pcapkit.utilities.conformance.report` raises.

    Warns:
        ProtocolWarning: As :func:`~pcapkit.utilities.conformance.report` warns.

    .. versionadded:: 1.13.0

    """
    for name, field in type(schema).__fields__.items():
        rule = field.rule
        if rule is None or not _holds(field, schema) or rule.where is not None and not rule.where(schema):
            continue
        value = schema[name]
        if value is None:
            continue
        for key, bits in rule.found(value, field, schema).items():
            report(f'{alias}: {tag}invalid {key or name}: reserved bits {bits:#x}, not 0',
                   refused=True, verdict=verdict)
