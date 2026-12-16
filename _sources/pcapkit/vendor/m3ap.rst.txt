==========================================================================
:class:`~pcapkit.protocols.application.m3ap.protocol.M3AP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.m3ap

.. list-table::

   * - :class:`M3AP_ProcedureCode <pcapkit.vendor.m3ap.procedure_code.ProcedureCode>`
     - M3AP Elementary Procedure Codes [*]_
   * - :class:`M3AP_ProtocolIE <pcapkit.vendor.m3ap.protocol_ie.ProtocolIE>`
     - M3AP Protocol IE Identifiers [*]_

Each reads the assignment from |pycrate|_'s installed, compiled M3AP
specification, as the crawlers of :doc:`ngap` do, which they subclass.

.. versionadded:: 1.12.0

M3AP Elementary Procedure Codes
===============================

.. module:: pcapkit.vendor.m3ap.procedure_code

Generates :class:`pcapkit.const.m3ap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.vendor.m3ap.procedure_code.ProcedureCode
   :members: ASN1
   :show-inheritance:

M3AP Protocol IE Identifiers
============================

.. module:: pcapkit.vendor.m3ap.protocol_ie

Generates :class:`pcapkit.const.m3ap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.vendor.m3ap.protocol_ie.ProtocolIE
   :members: ASN1
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 36.444
.. [*] 3GPP TS 36.444
