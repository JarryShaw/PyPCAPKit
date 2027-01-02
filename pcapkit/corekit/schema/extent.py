# -*- coding: utf-8 -*-
"""Declared Extent
=====================

.. module:: pcapkit.corekit.schema.extent

:mod:`pcapkit.corekit.schema.extent` reads the
:class:`~pcapkit.corekit.fields.extent.Extent` a header schema declares: the protocol's
reader keeps the trailer past it on its data, warning of the octets no specification
places there, and the rebuild gives it back to the maker (:issue:`4323`). It is one of the
:mod:`pcapkit.corekit.schema` helpers shared across the schema layer, not part of
the header schema framework in :mod:`pcapkit.protocols.schema`; see
:ref:`utilities-or-corekit`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING, cast

from pcapkit.utilities.exceptions import stacklevel
from pcapkit.utilities.warnings import TrailerWarning, warn

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.corekit.fields.extent import Extent
    from pcapkit.protocols.data import Data
    from pcapkit.protocols.schema import Schema

__all__ = ['extent_of', 'placed', 'keep_trailer']


def extent_of(schema: Any) -> Optional[Extent]:
    """Return the extent a schema, or its class, declares.

    Args:
        schema: Schema or schema class; anything else declares none.

    Returns:
        Its :class:`~pcapkit.corekit.fields.extent.Extent`, or :data:`None`.

    .. versionadded:: 1.13.0

    """
    return getattr(schema, '__extent__', None)


def placed(schema: Schema) -> int:
    """Count the octets, from the trailer's start, its extent's blocks place there.

    Each :class:`~pcapkit.corekit.fields.extent.TrailerBlock` present is sized
    from where the last one ended, and the sum is clamped to the trailer, so a
    block the capture cut places what it holds.

    Args:
        schema: The schema just parsed, which declares an extent.

    Returns:
        How many of the trailer's octets the blocks place.

    .. versionadded:: 1.13.0

    """
    extent = cast('Extent', extent_of(schema))
    trailer = getattr(schema, extent.name)  # type: bytes
    offset = 0
    for block in extent.trailing:
        if offset >= len(trailer):
            break
        if block.when(schema):
            size = block.size if isinstance(block.size, int) else block.size(schema, trailer[offset:])
            offset += max(size, 0)
    return min(offset, len(trailer))


def keep_trailer(schema: Schema, data: Data, *, alias: str, length: str,
                 padded_to: Optional[int] = None, declared: int | None = None) -> None:
    """Keep on a layer's data the trailer its schema read past the declared extent.

    The trailer is kept only when it holds octets, so a key in the data says
    there were some. Its octets past those its blocks place, as :func:`placed`
    counts them, warn, unless they are zero and end within ``padded_to``. A
    layer parsed on its own has no carrier to hand it ``padded_to``, so its zero
    pad warns. One given it records it as ``__padded_to__`` beside the trailer,
    which ``from_data`` hands its rebuild on its own, so that rebuild reads the
    pad as its parse did.

    Args:
        schema: The schema just parsed.
        data: The data model its reader builds.
        alias: The protocol's alias, which leads the warning.
        length: The specification's name for the Length field, which the
            warning names.
        padded_to: Octets, from the layer's start, a link layer pads its
            payload to, as Ethernet hands it ``padded_to``; :data:`None` where
            none does.
        declared: Octets the extent declares where another field gives them
            in place of the Length, as a jumbogram's Jumbo Payload Length does;
            :data:`None` for the Length's own.

    Raises:
        TypeError: If the schema declares no :class:`~pcapkit.corekit.fields.extent.Extent`.

    Warns:
        TrailerWarning: On octets no specification places.

    .. versionadded:: 1.13.0

    """
    extent = extent_of(schema)
    if extent is None:
        raise TypeError(f'{type(schema).__name__}: declares no extent')
    octets = getattr(schema, extent.name)
    if not octets:
        return
    data.__update__([
        (extent.name, octets),
    ])
    if padded_to is not None:
        data.__update__([
            ('__padded_to__', padded_to),
        ])

    rest = octets[placed(schema):]
    if rest and padded_to is not None:
        # NOTE: A trailer is read only once the Length's extent is, so it starts there (#4323).
        if extent.origin is not None:
            start = extent.origin + (getattr(schema, extent.field) if declared is None else declared)
        else:
            start = len(schema) - len(octets)
        window = padded_to - (start + len(octets) - len(rest))
        if window > 0 and not any(rest[:window]):
            rest = rest[window:]
    if rest:
        noun, verb, pronoun = ('octet', 'is', 'it') if len(rest) == 1 else ('octets', 'are', 'them')
        warn(f'{alias}: {len(rest)} {noun} past the {length} {verb} kept as a trailer, '
             f'though no specification places {pronoun} there', TrailerWarning, stacklevel=stacklevel())
