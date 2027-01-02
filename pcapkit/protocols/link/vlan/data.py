# -*- coding: utf-8 -*-
"""data models for 802.1Q/802.1ad VLAN tag types

The customer tag (802.1Q) and the service tag (802.1ad) carry an identical
layout, so :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag` and
:class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag` share the data model below.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from pcapkit.const.reg.ethertype import EtherType
    from pcapkit.const.vlan.priority_level import PriorityLevel

__all__ = ['VLAN', 'TCI']


@info_final
class TCI(Data):
    """Data model for tag control information."""

    #: Priority code point.
    pcp: PriorityLevel
    #: Drop eligible indicator.
    dei: bool
    #: VLAN identifier.
    vid: int

    if TYPE_CHECKING:
        def __init__(self, pcp: PriorityLevel, dei: bool, vid: int) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class VLAN(Protocol):
    """Data model for an 802.1Q/802.1ad VLAN tag."""

    #: Tag control information.
    tci: TCI
    #: Length/Type, an EtherType or the length of the payload.
    type: EtherType

    if TYPE_CHECKING:
        #: Octets captured past the length a Length/Type field gives, the pad
        #: among them, present only when there are any (:issue:`4424`).
        trailer: bytes

        def __init__(self, tci: TCI, type: EtherType) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
