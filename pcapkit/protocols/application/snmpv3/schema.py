# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for SNMPv3

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['SNMPv3']


@schema_final
class SNMPv3(Schema):
    """Header schema for an SNMPv3 message.

    A UDP datagram carries one message and nothing else (:rfc:`3417#section-3.1`),
    BER-encoded, so the schema holds the datagram's octets, which |pycrate|_
    decodes.

    """

    #: BER encoding of one ``SNMPv3Message``.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
