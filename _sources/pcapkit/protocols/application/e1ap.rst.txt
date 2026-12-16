E1AP - E1 Application Protocol
==============================

.. module:: pcapkit.protocols.application.e1ap
.. module:: pcapkit.protocols.application.e1ap.protocol

:mod:`pcapkit.protocols.application.e1ap.protocol` contains
:class:`~pcapkit.protocols.application.e1ap.protocol.E1AP`, which implements an
extractor for the E1 Application Protocol (E1AP), as specified in 3GPP TS 38.463. It is
a member of the :doc:`AP family <ap>`, whose page gives the decoding, the data models
and the limitations its members share; its procedure codes and protocol IE IDs resolve
to :class:`~pcapkit.const.e1ap.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.e1ap.protocol_ie.ProtocolIE`.

E1AP is the control plane between the gNB-CU-CP and a gNB-CU-UP, over E1.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 64
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_E1_Application_Protocol`)
to it.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.e1ap.protocol.E1AP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
