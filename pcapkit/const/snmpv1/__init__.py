# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` Constant Enumerations
==========================================================================================

.. module:: pcapkit.const.snmpv1

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` implementations. Available
enumerations include:

.. list-table::

   * - :class:`SNMPv1_PDUType <pcapkit.const.snmpv1.pdu_type.PDUType>`
     - SNMPv1 PDU Types [*]_
   * - :class:`SNMPv1_ErrorStatus <pcapkit.const.snmpv1.error_status.ErrorStatus>`
     - SNMPv1 Error Status Codes [*]_
   * - :class:`SNMPv1_GenericTrap <pcapkit.const.snmpv1.generic_trap.GenericTrap>`
     - SNMPv1 Generic Trap Types [*]_

.. [*] https://datatracker.ietf.org/doc/html/rfc1157#section-4.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1157#section-4.1.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1157#section-4.1.6

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.snmpv1.error_status import ErrorStatus as SNMPv1_ErrorStatus
    from pcapkit.const.snmpv1.generic_trap import GenericTrap as SNMPv1_GenericTrap
    from pcapkit.const.snmpv1.pdu_type import PDUType as SNMPv1_PDUType

__all__ = ['SNMPv1_PDUType', 'SNMPv1_ErrorStatus', 'SNMPv1_GenericTrap']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'SNMPv1_PDUType': ('pdu_type', 'PDUType'),
    'SNMPv1_ErrorStatus': ('error_status', 'ErrorStatus'),
    'SNMPv1_GenericTrap': ('generic_trap', 'GenericTrap'),
})
