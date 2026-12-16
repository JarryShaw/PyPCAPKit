==============================================================================
:class:`~pcapkit.protocols.application.rua.protocol.RUA` Constant Enumerations
==============================================================================

.. module:: pcapkit.const.rua

.. list-table::

   * - :class:`RUA_ProcedureCode <pcapkit.const.rua.procedure_code.ProcedureCode>`
     - RUA Elementary Procedure Codes [*]_
   * - :class:`RUA_ProtocolIE <pcapkit.const.rua.protocol_ie.ProtocolIE>`
     - RUA Protocol IE Identifiers [*]_

Each is generated from |pycrate|_'s compiled RUA specification rather than an
IANA-style registry, as :doc:`ngap` is.

.. versionadded:: 1.12.0

RUA Elementary Procedure Codes
==============================

.. module:: pcapkit.const.rua.procedure_code

Generated from :class:`pcapkit.vendor.rua.procedure_code.ProcedureCode`.

.. autoclass:: pcapkit.const.rua.procedure_code.ProcedureCode
   :members:
   :undoc-members:
   :show-inheritance:

RUA Protocol IE Identifiers
===========================

.. module:: pcapkit.const.rua.protocol_ie

Generated from :class:`pcapkit.vendor.rua.protocol_ie.ProtocolIE`.

.. autoclass:: pcapkit.const.rua.protocol_ie.ProtocolIE
   :members:
   :undoc-members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] 3GPP TS 25.468
.. [*] 3GPP TS 25.468
