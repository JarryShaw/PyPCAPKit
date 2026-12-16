==========================================================================
:class:`~pcapkit.protocols.application.x2ap.protocol.X2AP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.x2ap

.. list-table::

   * - :class:`X2AP_ProcedureCode <pcapkit.vendor.x2ap.procedure_code.ProcedureCode>`
     - X2AP Elementary Procedure Codes [*]_
   * - :class:`X2AP_ProtocolIE <pcapkit.vendor.x2ap.protocol_ie.ProtocolIE>`
     - X2AP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled X2AP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

X2AP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.x2ap.procedure_code

Generates :class:`pcapkit.const.x2ap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.x2ap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

X2AP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.x2ap.protocol_ie

Generates :class:`pcapkit.const.x2ap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.x2ap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 36.423
.. [*] 3GPP TS 36.423
