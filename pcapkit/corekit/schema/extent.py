# -*- coding: utf-8 -*-
"""Declared Extent
=====================

.. module:: pcapkit.corekit.schema.extent

:mod:`pcapkit.corekit.schema.extent` reads the
:class:`~pcapkit.corekit.fields.extent.Extent` a header schema declares: the protocol's
reader keeps the trailer past it on its data, and the rebuild gives it back to the
maker (:issue:`4323`). It is one of the
:mod:`pcapkit.corekit.schema` helpers shared across the schema layer, not part of
the header schema framework in :mod:`pcapkit.protocols.schema`; see
:ref:`utilities-or-corekit`.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.corekit.fields.extent import Extent
    from pcapkit.protocols.data import Data
    from pcapkit.protocols.schema import Schema

__all__ = ['extent_of', 'keep_trailer']


def extent_of(schema: 'Any') -> 'Optional[Extent]':
    """Return the extent a schema, or its class, declares.

    Args:
        schema: Schema or schema class; anything else declares none.

    Returns:
        Its :class:`~pcapkit.corekit.fields.extent.Extent`, or :data:`None`.

    .. versionadded:: 1.13.0

    """
    return getattr(schema, '__extent__', None)


def keep_trailer(schema: 'Schema', data: 'Data') -> 'None':
    """Keep on a layer's data the trailer its schema read past the declared extent.

    The trailer is kept only when it holds octets, so a key in the data says
    there were some.

    Args:
        schema: The schema just parsed.
        data: The data model its reader builds.

    Raises:
        TypeError: If the schema declares no :class:`~pcapkit.corekit.fields.extent.Extent`.

    .. versionadded:: 1.13.0

    """
    extent = extent_of(schema)
    if extent is None:
        raise TypeError(f'{type(schema).__name__}: declares no extent')
    octets = getattr(schema, extent.name)
    if octets:
        data.__update__([
            (extent.name, octets),
        ])
