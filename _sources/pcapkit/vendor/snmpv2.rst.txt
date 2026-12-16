SNMPv2 Vendor Crawlers
======================

.. module:: pcapkit.vendor.snmpv2

The crawlers of the protocol operations of :rfc:`3416`, which
:class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c` and
:class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3` share.

.. list-table::

   * - :class:`SNMPv2_PDUType <pcapkit.vendor.snmpv2.pdu_type.PDUType>`
     - SNMPv2 PDU Types [*]_
   * - :class:`SNMPv2_ErrorStatus <pcapkit.vendor.snmpv2.error_status.ErrorStatus>`
     - SNMPv2 Error Status Codes [*]_

.. versionadded:: 1.12.0

.. note::

   The crawlers do not crawl: they read a ``DATA`` literal and define no ``LINK``
   (:ref:`const-vendor-pairing`), since :rfc:`3416` requests no IANA registry for
   the codes it defines.

SNMPv2 PDU Types
================

.. module:: pcapkit.vendor.snmpv2.pdu_type

Generates :class:`pcapkit.const.snmpv2.pdu_type.PDUType`.

.. autoclass:: pcapkit.vendor.snmpv2.pdu_type.PDUType
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.snmpv2.pdu_type.DATA
   :no-value:

SNMPv2 Error Status Codes
=========================

.. module:: pcapkit.vendor.snmpv2.error_status

Generates :class:`pcapkit.const.snmpv2.error_status.ErrorStatus`.

.. autoclass:: pcapkit.vendor.snmpv2.error_status.ErrorStatus
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.snmpv2.error_status.DATA
   :no-value:

.. rubric:: Footnotes

.. [*] https://datatracker.ietf.org/doc/html/rfc3416#section-3
.. [*] https://datatracker.ietf.org/doc/html/rfc3416#section-3
