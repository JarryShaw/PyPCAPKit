# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""BGP-1 Constant Enumerations
=================================

.. module:: pcapkit.const.bgpv1

This module contains all constant enumerations of BGP-1 (:rfc:`1105`). Available
enumerations include:

.. list-table::

   * - :class:`BGPv1_MessageType <pcapkit.const.bgpv1.message_type.MessageType>`
     - BGP-1 Message Types [*]_
   * - :class:`BGPv1_Opcode <pcapkit.const.bgpv1.opcode.Opcode>`
     - BGP-1 NOTIFICATION Opcodes [*]_
   * - :class:`BGPv1_UpdateError <pcapkit.const.bgpv1.update_error.UpdateError>`
     - BGP-1 Update Error Subcodes [*]_

.. [*] https://datatracker.ietf.org/doc/html/rfc1105#section-3.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1105#section-3.5
.. [*] https://datatracker.ietf.org/doc/html/rfc1105#section-3.5

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.bgpv1.message_type import MessageType as BGPv1_MessageType
    from pcapkit.const.bgpv1.opcode import Opcode as BGPv1_Opcode
    from pcapkit.const.bgpv1.update_error import UpdateError as BGPv1_UpdateError

__all__ = ['BGPv1_MessageType', 'BGPv1_Opcode', 'BGPv1_UpdateError']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'BGPv1_MessageType': ('message_type', 'MessageType'),
    'BGPv1_Opcode': ('opcode', 'Opcode'),
    'BGPv1_UpdateError': ('update_error', 'UpdateError'),
})
