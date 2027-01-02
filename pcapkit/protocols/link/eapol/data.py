# -*- coding: utf-8 -*-
"""data models for EAP over LANs

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from pcapkit.const.eapol.packet_type import PacketType as Enum_PacketType

__all__ = ['EAPOL']


@info_final
class EAPOL(Protocol):
    """Data model for EAPOL PDUs."""

    #: Protocol Version.
    version: int
    #: Packet Type.
    type: Enum_PacketType
    #: Packet Body Length.
    length: int

    if TYPE_CHECKING:
        def __init__(self, version: int, type: Enum_PacketType, length: int) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
