==========================================================================
:class:`~pcapkit.protocols.application.e1ap.protocol.E1AP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.e1ap

.. list-table::

   * - :class:`E1AP_ProcedureCode <pcapkit.vendor.e1ap.procedure_code.ProcedureCode>`
     - E1AP Elementary Procedure Codes [*]_
   * - :class:`E1AP_ProtocolIE <pcapkit.vendor.e1ap.protocol_ie.ProtocolIE>`
     - E1AP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled E1AP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

E1AP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.e1ap.procedure_code

Generates :class:`pcapkit.const.e1ap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.e1ap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

E1AP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.e1ap.protocol_ie

Generates :class:`pcapkit.const.e1ap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.e1ap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 38.463
.. [*] 3GPP TS 38.463
