# -*- coding: utf-8 -*-
"""data models for TALI protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

__all__ = ['TALI']


@info_final
class TALI(Protocol):
    """Data model for a TALI message (:rfc:`3094#section-3.1`).

    .. versionadded:: 1.12.0

    """

    #: OPCODE, its four ASCII characters.
    opcode: str
    #: LENGTH, of the data payload.
    length: int
    #: Data payload, after the PRIMITIVE and the Primitive Operation where the
    #: message carries them.
    data: bytes

    if TYPE_CHECKING:
        #: PRIMITIVE, of an ``mgmt``, an ``xsrv`` and an ``spcl`` message.
        primitive: bytes
        #: Primitive Operation, of an ``mgmt`` message with octets for it.
        operation: int

        def __init__(self, opcode: str, length: int, data: bytes) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
