==============================================================================
:class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` Vendor Crawlers
==============================================================================

.. module:: pcapkit.vendor.snmpv1

.. list-table::

   * - :class:`SNMPv1_PDUType <pcapkit.vendor.snmpv1.pdu_type.PDUType>`
     - SNMPv1 PDU Types [*]_
   * - :class:`SNMPv1_ErrorStatus <pcapkit.vendor.snmpv1.error_status.ErrorStatus>`
     - SNMPv1 Error Status Codes [*]_
   * - :class:`SNMPv1_GenericTrap <pcapkit.vendor.snmpv1.generic_trap.GenericTrap>`
     - SNMPv1 Generic Trap Types [*]_

.. versionadded:: 1.12.0

.. note::

   The crawlers do not crawl: they read a ``DATA`` literal and define no ``LINK``
   (:ref:`const-vendor-pairing`), since :rfc:`1157` requests no IANA registry for
   the codes it defines.

SNMPv1 PDU Types
================

.. module:: pcapkit.vendor.snmpv1.pdu_type

Generates :class:`pcapkit.const.snmpv1.pdu_type.PDUType`.

.. autoclass:: pcapkit.vendor.snmpv1.pdu_type.PDUType
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.snmpv1.pdu_type.DATA
   :no-value:

SNMPv1 Error Status Codes
=========================

.. module:: pcapkit.vendor.snmpv1.error_status

Generates :class:`pcapkit.const.snmpv1.error_status.ErrorStatus`.

.. autoclass:: pcapkit.vendor.snmpv1.error_status.ErrorStatus
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.snmpv1.error_status.DATA
   :no-value:

SNMPv1 Generic Trap Types
=========================

.. module:: pcapkit.vendor.snmpv1.generic_trap

Generates :class:`pcapkit.const.snmpv1.generic_trap.GenericTrap`.

.. autoclass:: pcapkit.vendor.snmpv1.generic_trap.GenericTrap
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.snmpv1.generic_trap.DATA
   :no-value:

.. rubric:: Footnotes

.. [*] https://datatracker.ietf.org/doc/html/rfc1157#section-4.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1157#section-4.1.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1157#section-4.1.6
