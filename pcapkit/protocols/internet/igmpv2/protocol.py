# -*- coding: utf-8 -*-
"""IGMPv2 - Internet Group Management Protocol version 2
===========================================================

.. module:: pcapkit.protocols.internet.igmpv2.protocol

:mod:`pcapkit.protocols.internet.igmpv2.protocol` contains
:class:`~pcapkit.protocols.internet.igmpv2.protocol.IGMPv2`, which implements an
extractor for Internet Group Management Protocol version 2
(IGMPv2) [:rfc:`2236`]. It refuses a message of any other version; a
Membership Query with a zero ``max_resp_time`` is IGMPv1, not IGMPv2.

.. versionadded:: 1.6.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.protocols.internet.igmp.data import IGMP as Data_IGMP
from pcapkit.protocols.internet.igmp.protocol import IGMP as IGMPBase
from pcapkit.protocols.internet.igmp.schema import IGMP as Schema_IGMP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['IGMPv2']


class IGMPv2(IGMPBase[Data_IGMP, Schema_IGMP],
             schema=Schema_IGMP, data=Data_IGMP):
    """This class implements Internet Group Management Protocol version 2."""

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["Internet Group Management Protocol version 2"]:  # type: ignore[override]
        """Name of corresponding protocol."""
        return 'Internet Group Management Protocol version 2'

    @property
    def version(self) -> Literal[2]:
        """IGMP version this class reads, ``2``."""
        return 2

    @property
    def alias(self) -> Literal["IGMPv2"]:
        """Acronym of corresponding protocol."""
        return 'IGMPv2'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["IGMPv2"]]:  # type: ignore[override]
        """Index ID of the protocol.

        :rfc:`2236` names the protocol ``IGMPv2``, carrying its own version.

        Returns:
            Index ID of the protocol.

        """
        return ('IGMPv2',)
