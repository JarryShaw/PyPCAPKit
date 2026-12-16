# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` Constant Enumerations
=================================================================================

.. module:: pcapkit.const.eapol

This module contains all constant enumerations of
:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` implementations.
Available enumerations include:

.. list-table::

   * - :class:`EAPOL_PacketType <pcapkit.const.eapol.packet_type.PacketType>`
     - EAPOL Packet Types

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.eapol.packet_type import PacketType as EAPOL_PacketType

__all__ = ['EAPOL_PacketType']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'EAPOL_PacketType': ('packet_type', 'PacketType'),
})
