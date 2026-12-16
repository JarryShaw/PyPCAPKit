SNMPv2 Constant Enumerations
============================

.. module:: pcapkit.const.snmpv2

The protocol operations of :rfc:`3416`, which
:class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c` and
:class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3` share.

.. list-table::

   * - :class:`SNMPv2_PDUType <pcapkit.const.snmpv2.pdu_type.PDUType>`
     - SNMPv2 PDU Types [*]_
   * - :class:`SNMPv2_ErrorStatus <pcapkit.const.snmpv2.error_status.ErrorStatus>`
     - SNMPv2 Error Status Codes [*]_

.. versionadded:: 1.12.0

SNMPv2 PDU Types
================

.. module:: pcapkit.const.snmpv2.pdu_type

Generated from :class:`pcapkit.vendor.snmpv2.pdu_type.PDUType`.

.. autoclass:: pcapkit.const.snmpv2.pdu_type.PDUType
   :members:
   :undoc-members:
   :show-inheritance:

SNMPv2 Error Status Codes
=========================

.. module:: pcapkit.const.snmpv2.error_status

Generated from :class:`pcapkit.vendor.snmpv2.error_status.ErrorStatus`.

.. autoclass:: pcapkit.const.snmpv2.error_status.ErrorStatus
   :members:
   :undoc-members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://datatracker.ietf.org/doc/html/rfc3416#section-3
.. [*] https://datatracker.ietf.org/doc/html/rfc3416#section-3
