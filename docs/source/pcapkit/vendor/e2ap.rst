==========================================================================
:class:`~pcapkit.protocols.application.e2ap.protocol.E2AP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.e2ap

.. list-table::

   * - :class:`E2AP_ProcedureCode <pcapkit.vendor.e2ap.procedure_code.ProcedureCode>`
     - E2AP Elementary Procedure Codes [*]_
   * - :class:`E2AP_ProtocolIE <pcapkit.vendor.e2ap.protocol_ie.ProtocolIE>`
     - E2AP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled E2AP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

E2AP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.e2ap.procedure_code

Generates :class:`pcapkit.const.e2ap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.e2ap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

E2AP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.e2ap.protocol_ie

Generates :class:`pcapkit.const.e2ap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.e2ap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] O-RAN.WG3.E2AP
.. [*] O-RAN.WG3.E2AP
