# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for ForCES protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['ForCES']


@schema_final
class ForCES(Schema):
    """Header schema for a ForCES protocol layer message.

    An SCTP user message whose payload protocol identifier names a ForCES channel
    carries one message (:rfc:`5811#section-4.2.1`): its common header and its
    TLVs, which :meth:`ForCES.read <pcapkit.protocols.application.forces.protocol.ForCES.read>`
    decodes from these octets.

    """

    #: The message.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
