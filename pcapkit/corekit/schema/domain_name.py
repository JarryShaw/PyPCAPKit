# -*- coding: utf-8 -*-
"""Domain Name Codec
=======================

.. module:: pcapkit.corekit.schema.domain_name

:mod:`pcapkit.corekit.schema.domain_name` reads and writes the label sequence of
:rfc:`1035#section-3.1`, with the compression pointers of
:rfc:`1035#section-4.1.4`, renders it in presentation form, and measures it. It
works on octets and labels alone, for DNS, for ICMPv6's DNS Search List option
(:rfc:`8106#section-5.2`), which carries its names uncompressed, and for DHCP's
Domain Search option (:rfc:`3397#section-2`); :func:`read_compressed_name` reads
a name into DNS's or DHCP's data model. It is one of the
:mod:`pcapkit.corekit.schema` helpers shared across the schema layer, not part of
the header schema framework in :mod:`pcapkit.protocols.schema`; see
:ref:`utilities-or-corekit`.

.. versionadded:: 1.9.0

   Moved here from ``pcapkit.protocols.application.dns.schema`` (:issue:`2934`).

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.const.domain_name import NAME_LIMIT, POINTER_LIMIT
from pcapkit.utilities.conformance import Verdict
from pcapkit.utilities.exceptions import ProtocolError

__all__ = ['read_name', 'read_compressed_name', 'make_name', 'name_to_text', 'text_to_labels', 'name_length']

if TYPE_CHECKING:
    from typing import Callable, Optional, Sequence, Type, TypeVar

    from pcapkit.corekit.infoclass import Info

    _N = TypeVar('_N', bound=Info)


def read_name(data: 'bytes', pos: 'int', *, compression: 'bool' = True,
              follow: 'bool | Callable[[int, int], bool]' = True,
              alias: 'str' = 'DNS') -> 'tuple[tuple[bytes, ...], int, Optional[int], int]':
    """Read the domain name at ``pos`` in ``data``.

    Args:
        data: The octets compression pointers are offsets into, i.e. the whole
            DNS message for DNS.
        pos: Offset of the name in ``data``.
        compression: Whether a compression pointer may end the name.
        follow: Whether a pointer is followed; if not, the name ends at it,
            its labels those before it. A callable is given each pointer's
            offset and the offset it points to, in turn, before it is
            followed, and says.
        alias: Prefix of the error message.

    Returns:
        Every label of the name, the root's left out; how many of them are
        written in full at ``pos``; the offset the pointer ending the name
        there points to, or :obj:`None` where the root label ends it; and the
        offset just past the name at ``pos``.

    Raises:
        ProtocolError: If the name runs past the end of ``data``, holds a
            label type other than a plain label or, where ``compression``
            allows one, a pointer (:rfc:`6891#section-5`), or its pointers
            loop.

    .. versionchanged:: 1.10.0

       Takes ``follow`` (:issue:`3268`), which may be a callable
       (:issue:`3379`).

    """
    labels = []  # type: list[bytes]
    literal = None  # type: Optional[int]
    pointer = None  # type: Optional[int]
    end = None  # type: Optional[int]
    seen = set()  # type: set[int]
    cur = pos
    while True:
        if cur >= len(data):
            raise ProtocolError(f'{alias}: invalid format: domain name runs past the end of the buffer')
        octet = data[cur]
        if octet & 0xC0 == 0xC0:
            if not compression:
                raise ProtocolError(f'{alias}: invalid format: compression pointer in an uncompressed name')
            if cur + 1 >= len(data):
                raise ProtocolError(f'{alias}: invalid format: compression pointer runs past the end of the buffer')
            target = ((octet & 0x3F) << 8) | data[cur + 1]
            if end is None:
                literal, pointer, end = len(labels), target, cur + 2
            if not (follow(cur, target) if callable(follow) else follow):
                return tuple(labels), literal, pointer, end  # type: ignore[return-value]
            if target in seen:
                raise ProtocolError(f'{alias}: invalid format: compression pointer loop at offset {target}')
            seen.add(target)
            cur = target
            continue
        if octet & 0xC0:
            raise ProtocolError(f'{alias}: invalid format: unsupported label type {octet >> 6:#04b}')
        if octet == 0:
            if end is None:
                literal, end = len(labels), cur + 1
            return tuple(labels), literal, pointer, end  # type: ignore[return-value]
        label = data[cur + 1:cur + 1 + octet]
        if len(label) != octet:
            raise ProtocolError(f'{alias}: invalid format: domain name label runs past the end of the buffer')
        labels.append(label)
        cur += 1 + octet


def read_compressed_name(data: 'bytes', pos: 'int', model: 'Type[_N]', *, alias: 'str' = 'DNS',
                         verdict: 'Verdict | None' = None) -> 'tuple[_N, int]':
    """Read the domain name at ``pos`` in ``data`` where compression may end it, as DNS and DHCP's
    Domain Search option (:rfc:`3397#section-2`) write it.

    Each compression pointer is followed, as :func:`read_name` follows it.
    The first that refers to no prior offset, as :rfc:`1035#section-4.1.4`
    has each refer to a prior occurrence, is recorded for the caller to
    check. With ``verdict`` ``'expand'``, it is read as Wireshark's
    ``expand_dns_name`` reads it, which takes a pointer to 4 octets past its own
    first octet as looping and follows it no further, and shows no text for that
    name, nor for one over the 255 octets of :rfc:`1035#section-2.3.4`
    (:file:`epan/dissectors/packet-dns.c`).

    Args:
        data: The octets compression pointers are offsets into.
        pos: Offset of the name in ``data``.
        model: Data model of the name, built from its ``name``, ``labels``,
            ``literal`` and ``pointer``, as :func:`read_name` returns them and
            :func:`name_to_text` renders them, the text :obj:`None` where
            Wireshark shows none.
        alias: Prefix of the error message.
        verdict: How the engine mimicked reads the name, as
            :func:`~pcapkit.utilities.conformance.engine_verdict` gives it for
            the caller's site.

    Returns:
        The name, holding the first pointer that refers to no prior offset as
        ``__forward__``, its offset and the offset it points to, where there
        is one; and the offset just past the name at ``pos``.

    Raises:
        ProtocolError: As :func:`read_name` raises it.

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Takes the engine's ``verdict`` rather than reading
       :data:`~pcapkit.utilities.config.MIMIC` (:issue:`4338`).

    """
    forward = []  # type: list[tuple[int, int]]
    expand = verdict == Verdict.EXPAND

    def follow(offset: 'int', target: 'int') -> 'bool':
        if target > offset:
            forward.append((offset, target))
        # NOTE: expand_dns_name takes a pointer to 4 octets past its own first octet as
        # looping, and reads no further.
        return not expand or target != offset + 4

    labels, literal, pointer, end = read_name(data, pos, follow=follow, alias=alias)
    # NOTE: expand_dns_name names a name too long once its text and NUL fill MAX_DNAME_LEN:
    # over 255 octets, the labels its pointers lead to counted.
    if expand and (name_length(labels) > NAME_LIMIT or any(target == offset + 4 for offset, target in forward)):
        text = None  # type: Optional[str]
    else:
        text = name_to_text(labels)
    name = model(name=text, labels=labels, literal=literal, pointer=pointer)
    if forward:
        name.__update__([('__forward__', forward[0])])
    return name, end


def make_name(labels: 'Sequence[bytes]', *, literal: 'Optional[int]' = None, pointer: 'Optional[int]' = None,
              alias: 'str' = 'DNS') -> 'bytes':
    """Write a domain name, the inverse of :func:`read_name`.

    Args:
        labels: Every label of the name, the root's left out.
        literal: How many of ``labels`` to write in full; all of them if
            :obj:`None`.
        pointer: Offset a compression pointer after them points to, or
            :obj:`None` to end the name with the root label.
        alias: Prefix of the error message.

    Returns:
        The name's octets.

    Raises:
        ProtocolError: If a label written is empty or longer than 63 octets,
            ``literal`` is not a count of ``labels``, or ``pointer`` does not
            fit in 14 bits.

    """
    count = len(labels) if literal is None else literal
    if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= len(labels):
        raise ProtocolError(f'{alias}: invalid domain name layout: {count!r} of {len(labels)} labels')
    out = bytearray()
    for label in labels[:count]:
        if not isinstance(label, (bytes, bytearray)) or not 1 <= len(label) <= 63:
            raise ProtocolError(f'{alias}: invalid domain name label: {label!r}')
        out.append(len(label))
        out += label
    if pointer is None:
        out.append(0)
    elif isinstance(pointer, bool) or not isinstance(pointer, int) or not 0 <= pointer <= POINTER_LIMIT:
        raise ProtocolError(f'{alias}: invalid compression pointer: {pointer!r}')
    else:
        out += (0xC000 | pointer).to_bytes(2, 'big')
    return bytes(out)


def name_to_text(labels: 'Sequence[bytes]') -> 'str':
    """Render labels in presentation form (:rfc:`1035#section-5.1`).

    Args:
        labels: Every label of the name, the root's left out.

    Returns:
        The absolute name, e.g. ``www.example.com.``, with ``.`` and ``\\``
        escaped by a backslash, and any octet outside printable ASCII or a
        space as ``\\DDD``; the root is ``.``.

    """
    parts = []
    for label in labels:
        text = []
        for octet in label:
            char = chr(octet)
            if char in '.\\':
                text.append(f'\\{char}')
            elif 0x21 <= octet <= 0x7E:
                text.append(char)
            else:
                text.append(f'\\{octet:03d}')
        parts.append(''.join(text))
    return '.'.join(parts) + '.'


def text_to_labels(text: 'str', *, alias: 'str' = 'DNS') -> 'tuple[bytes, ...]':
    """Read a name in presentation form into labels, the inverse of :func:`name_to_text`.

    Args:
        text: The name; the trailing ``.`` is optional, and ``''`` or ``.``
            is the root.
        alias: Prefix of the error message.

    Returns:
        Every label of the name, the root's left out.

    Raises:
        ProtocolError: If ``text`` holds an empty label, or a backslash not
            followed by a character or by three decimal digits up to 255.

    """
    if text in ('', '.'):
        return ()
    labels = []  # type: list[bytes]
    label = bytearray()
    pos = 0
    while pos < len(text):
        char = text[pos]
        if char == '\\':
            digits = text[pos + 1:pos + 4]
            if len(digits) == 3 and digits.isdigit() and int(digits) <= 255:
                label.append(int(digits))
                pos += 4
                continue
            if pos + 1 >= len(text) or text[pos + 1].isdigit():
                raise ProtocolError(f'{alias}: invalid domain name escape: {text!r}')
            label += text[pos + 1].encode('utf-8')
            pos += 2
            continue
        if char == '.':
            if not label:
                raise ProtocolError(f'{alias}: invalid domain name: empty label in {text!r}')
            labels.append(bytes(label))
            label = bytearray()
            pos += 1
            continue
        label += char.encode('utf-8')
        pos += 1
    if label:
        labels.append(bytes(label))
    return tuple(labels)


def name_length(labels: 'Sequence[bytes]') -> 'int':
    """Octets of a domain name as :rfc:`1035#section-3.1` writes it, uncompressed.

    Args:
        labels: Every label of the name, the root's left out.

    Returns:
        Each label's octets and its length octet, and the root label's zero
        octet: the length :rfc:`1035#section-2.3.4` caps, which
        :data:`~pcapkit.corekit.const.domain_name.NAME_LIMIT` gives.

    .. versionadded:: 1.10.0

    """
    return sum(len(label) + 1 for label in labels) + 1
