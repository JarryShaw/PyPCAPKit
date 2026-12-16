X2AP - X2 Application Protocol
==============================

.. module:: pcapkit.protocols.application.x2ap
.. module:: pcapkit.protocols.application.x2ap.protocol

:mod:`pcapkit.protocols.application.x2ap.protocol` contains
:class:`~pcapkit.protocols.application.x2ap.protocol.X2AP`, which implements an
extractor for the X2 Application Protocol (X2AP), as specified in 3GPP TS 36.423. It is
a member of the :doc:`AP family <ap>`, whose page gives the decoding, the data models
and the limitations its members share; its procedure codes and protocol IE IDs resolve
to :class:`~pcapkit.const.x2ap.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.x2ap.protocol_ie.ProtocolIE`.

X2AP is the control plane between two E-UTRAN eNBs, or an eNB and an en-gNB, over X2.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 27
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.X2AP`)
to it.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.x2ap.protocol.X2AP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
