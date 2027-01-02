# -*- coding: utf-8 -*-
"""Bytes-Like Values
=======================

.. module:: pcapkit.corekit.schema.octets

:mod:`pcapkit.corekit.schema.octets` reads the octets of a bytes-like value, for
the fields that pack a value given as octets (:issue:`4215`). It is one of the
:mod:`pcapkit.corekit.schema` helpers shared across the schema layer, not part of
the header schema framework in :mod:`pcapkit.protocols.schema`; see
:ref:`utilities-or-corekit`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['as_octets']


def as_octets(value: object) -> Optional[bytes]:
    """The octets of a bytes-like value.

    Args:
        value: Value to read.

    Returns:
        ``value`` itself where it is :obj:`bytes`; the octets of any other
        object supporting the buffer protocol, as :meth:`memoryview.tobytes`
        reads them; otherwise :data:`None`.

    A :obj:`bytearray`, a :obj:`memoryview` and an :class:`array.array` are
    bytes-like, and one of a format wider than an octet gives the octets of its
    memory, in native byte order, as :obj:`bytes` of it does: what a slice or a
    length measures is octets, never items. An :obj:`int`, a :obj:`str` or
    :data:`None` is not, so it is never handed to :obj:`bytes`, which reads an
    :obj:`int` as that many zero octets.

    .. versionadded:: 1.13.0

    """
    if isinstance(value, bytes):
        return value
    # NOTE: A released memoryview raises ValueError rather than TypeError; it holds no octets either.
    try:
        view = memoryview(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    with view:
        return view.tobytes()
