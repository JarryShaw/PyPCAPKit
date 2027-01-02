# -*- coding: utf-8 -*-
"""data model for the Transportation Transport protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

__all__ = ['T2']


@info_final
class T2(Protocol):
    """Data model for T2 PDU."""

    #: Application Identifier.
    aid: int

    if TYPE_CHECKING:
        #: Source Port, present only under Application Identifier ``0x41``.
        srcport: int
        #: Destination Port, present only under Application Identifier ``0x41``.
        dstport: int

        def __init__(self, aid: int) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
