==========================================================================
:class:`~pcapkit.protocols.application.xwap.protocol.XwAP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.xwap

.. list-table::

   * - :class:`XwAP_ProcedureCode <pcapkit.vendor.xwap.procedure_code.ProcedureCode>`
     - XwAP Elementary Procedure Codes [*]_
   * - :class:`XwAP_ProtocolIE <pcapkit.vendor.xwap.protocol_ie.ProtocolIE>`
     - XwAP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled XwAP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

XwAP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.xwap.procedure_code

Generates :class:`pcapkit.const.xwap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.xwap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

XwAP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.xwap.protocol_ie

Generates :class:`pcapkit.const.xwap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.xwap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 36.463
.. [*] 3GPP TS 36.463
