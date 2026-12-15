F1AP - F1 Application Protocol
==============================

.. module:: pcapkit.protocols.application.f1ap
.. module:: pcapkit.protocols.application.f1ap.protocol

:mod:`pcapkit.protocols.application.f1ap.protocol` contains
:class:`~pcapkit.protocols.application.f1ap.protocol.F1AP`, which implements an
extractor for the F1 Application Protocol (F1AP), as specified in 3GPP TS 38.473. It
is a member of the :doc:`AP family <ap>`, whose page gives the decoding, the data
models and the limitations its members share; its procedure codes and protocol IE IDs
resolve to :class:`~pcapkit.const.f1ap.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.f1ap.protocol_ie.ProtocolIE`.

F1AP is the control plane between a gNB-CU and a gNB-DU, over F1.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 62
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_F1_Application_Protocol`)
to it.

Its PDU adds a fourth alternative to the family's, ``choice-extension``, a single
protocol IE that names no procedure, so it has its own :class:`PDUKind`.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.f1ap.protocol.F1AP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
   .. automethod:: make

   .. rubric:: Utilities

   .. automethod:: _read_pdu

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.f1ap.protocol.PDUKind
   :members:
   :show-inheritance:
