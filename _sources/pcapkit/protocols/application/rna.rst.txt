RNA - RNSAP User Adaption
=========================

.. module:: pcapkit.protocols.application.rna
.. module:: pcapkit.protocols.application.rna.protocol

:mod:`pcapkit.protocols.application.rna.protocol` contains
:class:`~pcapkit.protocols.application.rna.protocol.RNA`, which implements an extractor
for the RNSAP User Adaption (RNA), as specified in 3GPP TS 25.471. It is a member of the
:doc:`AP family <ap>`, whose page gives the decoding, the data models and the
limitations its members share; its procedure codes and protocol IE IDs resolve to
:class:`~pcapkit.const.rna.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.rna.protocol_ie.ProtocolIE`.

RNA carries RNSAP messages between two Home Node Bs, or a Home Node B and its gateway,
over Iurh. :attr:`SCTP.__proto__
<pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>` dispatches PPID 42
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_RNA`)
to it.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.rna.protocol.RNA
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
