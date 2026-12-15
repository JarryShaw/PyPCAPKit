==========================================================================
:class:`~pcapkit.protocols.application.s1ap.protocol.S1AP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.s1ap

.. list-table::

   * - :class:`S1AP_ProcedureCode <pcapkit.vendor.s1ap.procedure_code.ProcedureCode>`
     - S1AP Elementary Procedure Codes [*]_
   * - :class:`S1AP_ProtocolIE <pcapkit.vendor.s1ap.protocol_ie.ProtocolIE>`
     - S1AP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled S1AP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

S1AP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.s1ap.procedure_code

Generates :class:`pcapkit.const.s1ap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.s1ap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

S1AP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.s1ap.protocol_ie

Generates :class:`pcapkit.const.s1ap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.s1ap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 36.413
.. [*] 3GPP TS 36.413
