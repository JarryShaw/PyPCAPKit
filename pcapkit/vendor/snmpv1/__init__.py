# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` Vendor Crawlers
====================================================================================

.. module:: pcapkit.vendor.snmpv1

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` implementations. Available
enumerations include:

.. list-table::

   * - :class:`SNMPv1_PDUType <pcapkit.vendor.snmpv1.pdu_type.PDUType>`
     - SNMPv1 PDU Types [*]_
   * - :class:`SNMPv1_ErrorStatus <pcapkit.vendor.snmpv1.error_status.ErrorStatus>`
     - SNMPv1 Error Status Codes [*]_
   * - :class:`SNMPv1_GenericTrap <pcapkit.vendor.snmpv1.generic_trap.GenericTrap>`
     - SNMPv1 Generic Trap Types [*]_

.. [*] https://datatracker.ietf.org/doc/html/rfc1157#section-4.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1157#section-4.1.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1157#section-4.1.6

"""

from pcapkit.vendor.snmpv1.error_status import ErrorStatus as SNMPv1_ErrorStatus
from pcapkit.vendor.snmpv1.generic_trap import GenericTrap as SNMPv1_GenericTrap
from pcapkit.vendor.snmpv1.pdu_type import PDUType as SNMPv1_PDUType

__all__ = ['SNMPv1_PDUType', 'SNMPv1_ErrorStatus', 'SNMPv1_GenericTrap']
