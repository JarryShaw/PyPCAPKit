# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for TALI protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['TALI']


@schema_final
class TALI(Schema):
    """Header schema for a TALI message.

    An SCTP user message whose payload protocol identifier names TALI carries one
    message: its header and its data payload (:rfc:`3094#section-3.1`), which
    :meth:`TALI.read <pcapkit.protocols.application.tali.protocol.TALI.read>`
    decodes from these octets.

    """

    #: The message.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
