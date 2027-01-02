# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for ENRP protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['ENRP']


@schema_final
class ENRP(Schema):
    """Header schema for an ENRP message.

    An SCTP user message whose payload protocol identifier names ENRP carries one
    message: its header, its fixed fields, its parameters and its padding, which
    :meth:`ENRP.read <pcapkit.protocols.application.enrp.protocol.ENRP.read>`
    decodes from these octets.

    """

    #: The message, with its padding.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
