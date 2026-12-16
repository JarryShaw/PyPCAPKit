================================================================================
:class:`~pcapkit.protocols.application.m2ap.protocol.M2AP` Constant Enumerations
================================================================================

.. module:: pcapkit.const.m2ap

.. list-table::

   * - :class:`M2AP_ProcedureCode <pcapkit.const.m2ap.procedure_code.ProcedureCode>`
     - M2AP Elementary Procedure Codes [*]_
   * - :class:`M2AP_ProtocolIE <pcapkit.const.m2ap.protocol_ie.ProtocolIE>`
     - M2AP Protocol IE Identifiers [*]_

Each is generated from |pycrate|_'s compiled M2AP specification rather than an
IANA-style registry, as :doc:`ngap` is.

.. versionadded:: 1.12.0

M2AP Elementary Procedure Codes
===============================

.. module:: pcapkit.const.m2ap.procedure_code

Generated from :class:`pcapkit.vendor.m2ap.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.const.m2ap.procedure_code.ProcedureCode
   :members:
   :undoc-members:
   :show-inheritance:

M2AP Protocol IE Identifiers
============================

.. module:: pcapkit.const.m2ap.protocol_ie

Generated from :class:`pcapkit.vendor.m2ap.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.const.m2ap.protocol_ie.ProtocolIE
   :members:
   :undoc-members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 36.443
.. [*] 3GPP TS 36.443
