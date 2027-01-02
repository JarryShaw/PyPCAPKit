# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for DDP protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['DDP']


@schema_final
class DDP(Schema):
    """Header schema for a DDP Segment Chunk and a DDP Stream Session Control message.

    An SCTP user message whose payload protocol identifier names one carries it
    (:rfc:`5043#section-5.2`): its DDP-SSN, then a DDP segment (:rfc:`5041#section-4.4`)
    or a Function Code and Private Data, which
    :meth:`DDP.read <pcapkit.protocols.application.ddp.protocol.DDP.read>` decodes
    from these octets.

    """

    #: The chunk or the message.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
