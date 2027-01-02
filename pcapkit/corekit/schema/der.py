# -*- coding: utf-8 -*-
"""BER Encoding Size
=======================

.. module:: pcapkit.corekit.schema.der

:mod:`pcapkit.corekit.schema.der` sizes a BER encoding (ITU-T X.690), and tells
the lengths DER bars, for the CGA Parameters public key ICMPv6 and the Mobility
Header both read [:rfc:`3972#section-3`], and for ICMPv6's certificates and trust
anchor names, and checks such a key's shape (:issue:`4156`). It is one of the
:mod:`pcapkit.corekit.schema` helpers shared across the schema layer; see
:ref:`utilities-or-corekit`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['der_size', 'spki_shaped', 'EMPTY_SPKI']

#: An ``AlgorithmIdentifier`` of the OBJECT IDENTIFIER ``0.0`` and a BIT STRING of no
#: bits, which :func:`spki_shaped` takes: a maker's stand-in for a public key it is
#: not given (:issue:`4156`).
EMPTY_SPKI = bytes.fromhex('30083003060100030100')


def der_size(octets: bytes) -> tuple[Optional[int], Optional[str]]:
    """Octets the BER encoding ``octets`` open with takes (ITU-T X.690 8.1.3, 8.1.5 and 10.1).

    Args:
        octets: the encoding, then what follows it, two octets or more.

    Returns:
        Its identifier, length and contents octets, from one-octet tags, and
        of an indefinite length its end-of-contents octets too; :data:`None`
        where they run past ``octets``. Then ``'indefinite'``, or
        ``'non-minimal'`` for a definite length of more octets than it takes,
        where DER bars its own length, and :data:`None` otherwise.

    """
    first = octets[1]
    count = first & 0x7F if first > 0x80 else 0
    barred = ('indefinite' if first == 0x80 else 'non-minimal'
              if count and len(octets) > 2 and (not octets[2] or count == 1 and octets[2] < 0x80) else None)
    offset, depth = 0, 0
    while True:
        if depth and octets[offset:offset + 2] == b'\x00\x00':
            offset, depth = offset + 2, depth - 1
        elif offset + 2 > len(octets):
            return None, barred
        elif octets[offset + 1] == 0x80:
            offset, depth = offset + 2, depth + 1
            continue
        else:
            first = octets[offset + 1]
            count = first & 0x7F if first > 0x80 else 0
            if offset + 2 + count > len(octets):
                return None, barred
            offset += 2 + count + (int.from_bytes(octets[offset + 2:offset + 2 + count], 'big') if count else first)
            if offset > len(octets):
                return None, barred
        if not depth:
            return offset, barred


def _tag_size(octets: bytes) -> Optional[int]:
    """Identifier octets the encoding ``octets`` open with takes, of a multi-octet tag too (ITU-T X.690 8.1.2.4)."""
    if octets[0] & 0x1F != 0x1F:
        return 1
    return next((index + 1 for index in range(1, len(octets)) if not octets[index] & 0x80), None)


def _sized(octets: bytes) -> tuple[Optional[int], Optional[str]]:
    """:func:`der_size` of ``octets``, read past a multi-octet tag; two :data:`None` where no length follows it."""
    tag = _tag_size(octets)
    if tag is None or len(octets) <= tag:
        return None, None
    # NOTE: der_size reads no identifier octet at the top level, so the tag's last stands in for it.
    size, barred = der_size(octets[tag - 1:])
    return None if size is None else size + tag - 1, barred


def _contents(octets: bytes) -> bytes:
    """The contents octets of the one encoding ``octets`` hold, as :func:`_sized` sizes it."""
    tag = cast('int', _tag_size(octets))
    first = octets[tag]
    return octets[tag + 1 + (first & 0x7F if first > 0x80 else 0):len(octets) - (2 if first == 0x80 else 0)]


def _items(octets: bytes) -> Optional[list[bytes]]:
    """The encodings ``octets`` hold one after another, or :data:`None` where they hold no whole ones."""
    offset, items = 0, []  # type: int, list[bytes]
    while offset < len(octets):
        size = _sized(octets[offset:])[0] if len(octets) - offset > 1 else None
        if size is None:
            return None
        items.append(octets[offset:offset + size])
        offset += size
    return items


def _oid_shaped(contents: bytes) -> bool:
    """Whether OBJECT IDENTIFIER ``contents`` hold whole subidentifiers, none led by ``0x80`` (ITU-T X.690 8.19.2)."""
    # NOTE: A subidentifier opens the contents, or follows an octet of bit 8 clear, its predecessor's last.
    return bool(contents) and contents[-1] < 0x80 and all(octet != 0x80 or index and contents[index - 1] & 0x80
                                                          for index, octet in enumerate(contents))


def _der_encodings(octets: bytes) -> bool:
    """Whether ``octets`` are whole encodings of DER tags and lengths, as those a constructed one holds are.

    A tag takes the multi-octet form for a number of 31 or more only, its first
    subsequent octet not ``0x80`` (ITU-T X.690 8.1.2.2 and 8.1.2.4.2), and a
    length takes the definite form of the fewest octets (10.1).

    """
    items = _items(octets)
    if items is None:
        return False
    for each in items:
        if each[0] & 0x1F == 0x1F and not 0x1F <= each[1] != 0x80:
            return False
        if _sized(each)[1] is not None or each[0] & 0x20 and not _der_encodings(_contents(each)):
            return False
    return True


def spki_shaped(octets: bytes, wireshark: bool = False) -> bool:
    """Whether ``octets`` are shaped as one ``SubjectPublicKeyInfo`` (:rfc:`5280#section-4.1`).

    Args:
        octets: The encoding.
        wireshark: Whether to take what tshark 5.0.1 reads silently: an
            ``AlgorithmIdentifier`` of no element, unused bits of no octet, an
            OBJECT IDENTIFIER of no whole subidentifier or one led by ``0x80``,
            a tag or length DER bars inside the key, and parameters of a
            constructed encoding holding no whole encodings.

    Returns:
        Whether one SEQUENCE takes all of ``octets``, and holds an
        ``AlgorithmIdentifier`` SEQUENCE, then a BIT STRING, and nothing more;
        each length is read as :func:`der_size` reads it. The
        ``AlgorithmIdentifier`` holds an OBJECT IDENTIFIER of whole
        subidentifiers, one or more, none led by ``0x80`` (ITU-T X.690 8.19.2 and
        8.19.4), then at most its parameters (:rfc:`5280#section-4.1.1.2`); the
        BIT STRING holds an initial octet of 0 to 7 unused bits, 0 where no octet
        follows it (8.6.2.2 and 8.6.2.3); and each constructed encoding inside
        the key holds whole encodings (8.1), each tag and length inside it, in
        a constructed encoding too, of the form DER takes (8.1.2 and 10.1).
        Tags inside the key are read in their multi-octet form too (8.1.2.4).

    """
    if len(octets) < 2 or octets[0] != 0x30 or der_size(octets)[0] != len(octets):
        return False
    fields = _items(_contents(octets))
    if fields is None or [each[0] for each in fields] != [0x30, 0x03]:
        return False
    algorithm, bits = _items(_contents(fields[0])), _contents(fields[1])
    if algorithm is None or len(algorithm) > 2 or (algorithm[0][0] != 0x06 if algorithm else not wireshark):
        return False
    if not wireshark and (not _oid_shaped(_contents(algorithm[0])) or not _der_encodings(_contents(octets))):
        return False
    return bool(bits) and bits[0] <= 7 and (len(bits) > 1 or not bits[0] or wireshark)
