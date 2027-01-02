# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for ASAP protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['ASAP']


@schema_final
class ASAP(Schema):
    """Header schema for an ASAP message.

    An SCTP user message whose payload protocol identifier names ASAP carries one
    message (:rfc:`5352#section-2.1`): its header, its parameters and its padding,
    which :meth:`ASAP.read <pcapkit.protocols.application.asap.protocol.ASAP.read>`
    decodes from these octets.

    """

    #: The message, with its padding.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
