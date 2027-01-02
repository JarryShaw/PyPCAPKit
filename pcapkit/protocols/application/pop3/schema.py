# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for post office protocol version 3

.. versionadded:: 1.10.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['POP3']


@schema_final
class POP3(Schema):
    """Header schema for POP3 packet."""

    #: Packet data.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
