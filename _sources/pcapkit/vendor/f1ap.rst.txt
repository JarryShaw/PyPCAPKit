==========================================================================
:class:`~pcapkit.protocols.application.f1ap.protocol.F1AP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.f1ap

.. list-table::

   * - :class:`F1AP_ProcedureCode <pcapkit.vendor.f1ap.procedure_code.ProcedureCode>`
     - F1AP Elementary Procedure Codes [*]_
   * - :class:`F1AP_ProtocolIE <pcapkit.vendor.f1ap.protocol_ie.ProtocolIE>`
     - F1AP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled F1AP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

F1AP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.f1ap.procedure_code

Generates :class:`pcapkit.const.f1ap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.f1ap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

F1AP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.f1ap.protocol_ie

Generates :class:`pcapkit.const.f1ap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.f1ap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 38.473
.. [*] 3GPP TS 38.473
