# -*- coding: utf-8 -*-
"""Whole List Entries
========================

.. module:: pcapkit.corekit.schema.entries

:mod:`pcapkit.corekit.schema.entries` refuses a list length that leaves part of a
fixed-width entry, for the lists of SCTP's parameters, causes and chunks and of
HIP's parameters through :func:`whole_entries`, and for the item lists of MH's
mobility options and of CGA Parameters' Extension Fields through
:func:`item_list_length`. It is one of the
:mod:`pcapkit.corekit.schema` helpers shared across the schema layer, not part of
the header schema framework in :mod:`pcapkit.protocols.schema`; see
:ref:`utilities-or-corekit`.

.. versionadded:: 1.10.0

.. versionchanged:: 1.13.0

   Holds :func:`item_list_length`, moved here from
   ``pcapkit.protocols.internet.mh.schema`` (:issue:`4111`).

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Callable

__all__ = ['whole_entries', 'item_list_length']


def whole_entries(length: Callable[[dict[str, Any]], int], width: int,
                  message: str) -> Callable[[dict[str, Any]], int]:
    """Refuse a list length that leaves part of a fixed-width entry.

    Args:
        length: Callback computing the length of a list of ``width``-octet
            entries from the packet data.
        width: Octets of each entry.
        message: What the refusal says, led by the protocol's alias, as a
            :meth:`str.format_map` template the packet data fills in.

    Returns:
        A callback returning that length, which raises
        :exc:`~pcapkit.utilities.exceptions.ProtocolError` where it is no whole
        number of entries: a structural refusal (:ref:`rfc-conformance`), quiet
        under a next-layer fallback (:issue:`2588`). A length of zero or below,
        as a pack resolves the field before it has one, passes.

    .. versionadded:: 1.10.0

    """
    def callback(pkt: dict[str, Any]) -> int:
        value = length(pkt)
        if value > 0 and value % width:
            raise ProtocolError(f'{message.format_map(pkt)}, not a whole number of {width}-octet entries')
        return value
    return callback


def item_list_length(width: int, label: str, offset: int = 0) -> Callable[[dict[str, Any]], int]:
    """Return a callback sizing a list of fixed-width items from a ``length`` field.

    Args:
        width: Octets of each item.
        label: Name of the structure the list is in, for the error message,
            as ``'OptNo'`` for a mobility option.
        offset: Octets the ``length`` counts ahead of the list.

    Returns:
        A callback returning the octets of the list.

    The callback raises :exc:`~pcapkit.utilities.exceptions.ProtocolError` for a
    length that leaves part of an item, its message led by the ``__alias__`` the
    packet holds, or by ``MH``, whose schemas hold none, which
    :class:`~pcapkit.corekit.fields.collections.ListField` would otherwise refuse
    with a :exc:`~pcapkit.utilities.exceptions.FieldValueError`, logged even
    where the refusal is handled (:issue:`2694`). A length short of ``offset``
    is left to the parser of the structure, which refuses it.

    .. versionadded:: 1.6.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.internet.mh.schema`, with no alias
       there, and leads its message with the packet's ``__alias__``, for ICMPv6
       reading the Extension Fields of CGA Parameters (:issue:`4111`).

    """
    def callback(pkt: dict[str, Any]) -> int:
        length = pkt['length'] - offset
        if length > 0 and length % width:
            # NOTE: MH, the first protocol to read these lists, puts no alias in its packets (#4111).
            alias = pkt.get('__alias__', 'MH')
            raise ProtocolError(f'{alias}: [{label} {pkt["type"]}] invalid length: {pkt["length"]}, '
                                f'not a whole number of {width}-octet items')
        return length
    return callback
