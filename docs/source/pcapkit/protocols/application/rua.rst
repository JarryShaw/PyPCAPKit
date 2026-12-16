RUA - RANAP User Adaption
=========================

.. module:: pcapkit.protocols.application.rua
.. module:: pcapkit.protocols.application.rua.protocol

:mod:`pcapkit.protocols.application.rua.protocol` contains
:class:`~pcapkit.protocols.application.rua.protocol.RUA`, which implements an extractor
for the RANAP User Adaption (RUA), as specified in 3GPP TS 25.468. It is a member of the
:doc:`AP family <ap>`, whose page gives the decoding, the data models and the
limitations its members share; its procedure codes and protocol IE IDs resolve to
:class:`~pcapkit.const.rua.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.rua.protocol_ie.ProtocolIE`.

RUA carries RANAP messages between a Home Node B and its gateway, over Iuh.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 19
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.RUA`)
to it.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.rua.protocol.RUA
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
