# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""SNMPv2 Vendor Crawlers
============================

.. module:: pcapkit.vendor.snmpv2

This module contains all vendor crawlers of the protocol operations of :rfc:`3416`,
which :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c` and
:class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3` share. Available
enumerations include:

.. list-table::

   * - :class:`SNMPv2_PDUType <pcapkit.vendor.snmpv2.pdu_type.PDUType>`
     - SNMPv2 PDU Types [*]_
   * - :class:`SNMPv2_ErrorStatus <pcapkit.vendor.snmpv2.error_status.ErrorStatus>`
     - SNMPv2 Error Status Codes [*]_

.. [*] https://datatracker.ietf.org/doc/html/rfc3416#section-3
.. [*] https://datatracker.ietf.org/doc/html/rfc3416#section-3

"""

from pcapkit.vendor.snmpv2.error_status import ErrorStatus as SNMPv2_ErrorStatus
from pcapkit.vendor.snmpv2.pdu_type import PDUType as SNMPv2_PDUType

__all__ = ['SNMPv2_PDUType', 'SNMPv2_ErrorStatus']
