# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema shared by the 3GPP application protocols

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['AP']


@schema_final
class AP(Schema):
    """Header schema for a 3GPP application protocol PDU.

    An SCTP DATA chunk whose payload protocol identifier names one of the
    protocols carries exactly one aligned-PER-encoded PDU of it and nothing else,
    so there is no length field to read and no framing to resolve. The whole
    payload is the encoding, and its structure only becomes visible once the
    ASN.1 decoder has run.

    """

    #: Aligned PER encoding of one PDU.
    data: bytes = BytesField(lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: bytes) -> None: ...
