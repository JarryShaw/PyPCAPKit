# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for SIMCO protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['SIMCO']


@schema_final
class SIMCO(Schema):
    """Header schema for a SIMCO message.

    An SCTP user message whose payload protocol identifier names SIMCO carries one
    message (draft-kiesel-midcom-simco-sctp-02, section 4.3): its header and its
    attributes (:rfc:`4540#section-4`), which
    :meth:`SIMCO.read <pcapkit.protocols.application.simco.protocol.SIMCO.read>`
    decodes from these octets.

    """

    #: The message.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
