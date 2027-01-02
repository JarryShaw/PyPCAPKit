# -*- coding: utf-8 -*-
"""Conditional Fields
========================

.. module:: pcapkit.corekit.schema.conditional

:mod:`pcapkit.corekit.schema.conditional` walks every
:class:`~pcapkit.corekit.fields.misc.ConditionalField` wrapping a field, however
deeply they nest, to the field a packet holds, so a field is absent wherever any of
their conditions fails, as :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>`
reads it (:issue:`4400`). It is one of the :mod:`pcapkit.corekit.schema` helpers
shared across the schema layer, not part of the header schema framework in
:mod:`pcapkit.protocols.schema`; see :ref:`utilities-or-corekit`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Mapping

    from pcapkit.corekit.fields.field import FieldBase

__all__ = []  # type: list[str]


def _present(field: FieldBase, packet: dict[str, Any]) -> FieldBase | None:
    """The field a schema reads and packs for ``field``, through every conditional field wrapping it.

    Args:
        field: A field of the schema, as called on ``packet``.
        packet: Packet data.

    Returns:
        The field the innermost condition wraps, as called on ``packet``, or ``field``
        itself where no condition wraps it; :data:`None` where any condition fails, so
        the field is absent (:issue:`4400`).

    """
    # NOTE: Told by ``_checks_as`` rather than by class, as this module imports no field module.
    while field._checks_as == 'wrap':  # pylint: disable=protected-access
        if not field.test(packet):  # type: ignore[attr-defined]
            return None
        field = field.field(packet)  # type: ignore[attr-defined]
    return field


def _held(field: FieldBase, packet: Mapping[str, Any]) -> FieldBase | None:
    """The field a packet holds for ``field``, as declared, through every conditional field wrapping it.

    Unlike :func:`_present`, each condition is tested without calling the
    wrapped field, whose callbacks may need a key ``packet`` lacks, such as
    ``__length__``.

    Args:
        field: A field of the schema, as declared.
        packet: The values the conditions test, a schema's or a packet's.

    Returns:
        The field the innermost condition wraps, as declared, or ``field``
        itself where no condition wraps it; :data:`None` where any condition
        fails (:issue:`4400`).

    """
    while field._checks_as == 'wrap':  # pylint: disable=protected-access
        if not field.test(packet):  # type: ignore[attr-defined]
            return None
        field = field.field  # type: ignore[attr-defined]
    return field
