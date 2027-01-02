# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for SNMPv2c

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['SNMPv2c']


@schema_final
class SNMPv2c(Schema):
    """Header schema for an SNMPv2c message.

    A UDP datagram carries one message and nothing else (:rfc:`3417#section-3.1`),
    BER-encoded, so the schema holds the datagram's octets, which |pycrate|_
    decodes.

    """

    #: BER encoding of one ``Message``.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
