# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for Shim6 protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['Shim6']

if TYPE_CHECKING:
    from pcapkit.protocols.protocol import ProtocolBase


@schema_final
class Shim6(Schema):
    """Header schema for Shim6 headers.

    The two octets every IPv6 extension header opens with
    (:rfc:`6564#section-4`), then the rest, which
    :meth:`Shim6.read <pcapkit.protocols.internet.shim6.protocol.Shim6.read>`
    reads as far as the ``Hdr Ext Len`` bounds it.

    """

    #: Next header.
    next: Enum_TransType = EnumField(length=1, namespace=Enum_TransType)
    #: Hdr Ext Len, in 8-octet units past the first 8 octets.
    len: int = UInt8Field()
    #: Everything after the two fixed octets.
    payload: bytes = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, next: Enum_TransType | int, len: int,  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     payload: bytes | ProtocolBase | Schema) -> None: ...
