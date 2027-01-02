# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for network news transfer protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['NNTP']


@schema_final
class NNTP(Schema):
    """Header schema for NNTP packet."""

    #: Packet data.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
