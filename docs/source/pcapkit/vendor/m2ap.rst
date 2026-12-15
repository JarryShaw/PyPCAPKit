==========================================================================
:class:`~pcapkit.protocols.application.m2ap.protocol.M2AP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.m2ap

.. list-table::

   * - :class:`M2AP_ProcedureCode <pcapkit.vendor.m2ap.procedure_code.ProcedureCode>`
     - M2AP Elementary Procedure Codes [*]_
   * - :class:`M2AP_ProtocolIE <pcapkit.vendor.m2ap.protocol_ie.ProtocolIE>`
     - M2AP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled M2AP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

M2AP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.m2ap.procedure_code

Generates :class:`pcapkit.const.m2ap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.m2ap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

M2AP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.m2ap.protocol_ie

Generates :class:`pcapkit.const.m2ap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.m2ap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 36.443
.. [*] 3GPP TS 36.443
