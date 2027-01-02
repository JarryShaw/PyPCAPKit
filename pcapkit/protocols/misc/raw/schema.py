# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for raw packet"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['Raw']

if TYPE_CHECKING:
    from pcapkit.protocols.protocol import ProtocolBase


@schema_final
class Raw(Schema):
    """Schema for raw packet."""

    #: Packet data.
    packet: bytes = PayloadField(length=lambda x: x['__length__'], default=b'')

    if TYPE_CHECKING:
        def __init__(self, packet: bytes | Schema | ProtocolBase) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
