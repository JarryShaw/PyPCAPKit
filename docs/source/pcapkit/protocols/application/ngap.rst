NGAP - NG Application Protocol
==============================

.. module:: pcapkit.protocols.application.ngap
.. module:: pcapkit.protocols.application.ngap.protocol

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.application.ngap._PYCRATE``,
   ``pcapkit.protocols.application.ngap._PDU_LOCK``,
   ``pcapkit.protocols.application.ngap.load_pycrate``,
   ``pcapkit.protocols.application.ngap.PDUKind``,
   ``pcapkit.protocols.application.ngap.Criticality``,
   ``pcapkit.protocols.application.ngap._convert`` and
   ``pcapkit.protocols.application.ngap._revert``, with no alias:
   :mod:`pcapkit.protocols.application.ngap` exports the protocol class alone
   (:issue:`2534`). So are ``pcapkit.protocols.schema.application.ngap`` and
   ``pcapkit.protocols.data.application.ngap``: the modules moved into this
   package.

.. versionremoved:: 1.12.0

   ``pcapkit.protocols.application.ngap.protocol.load_pycrate``,
   ``pcapkit.protocols.application.ngap.protocol.PDUKind``,
   ``pcapkit.protocols.application.ngap.protocol.Criticality``,
   ``pcapkit.protocols.application.ngap.protocol._PYCRATE``,
   ``pcapkit.protocols.application.ngap.protocol._PDU_LOCK``,
   ``pcapkit.protocols.application.ngap.protocol._convert`` and
   ``pcapkit.protocols.application.ngap.protocol._revert``, the modules
   ``pcapkit.protocols.application.ngap.schema`` and
   ``pcapkit.protocols.application.ngap.data``, and the package's aliases
   ``pcapkit.protocols.application.ngap.Schema_NGAP``,
   ``pcapkit.protocols.application.ngap.Data_NGAP``,
   ``pcapkit.protocols.application.ngap.Data_IE``,
   ``pcapkit.protocols.application.ngap.Data_Choice``,
   ``pcapkit.protocols.application.ngap.Data_BitString`` and
   ``pcapkit.protocols.application.ngap.Data_Sequence``, with no alias: they
   moved to :doc:`ap`, the family base NGAP shares with the other 3GPP and O-RAN
   application protocols (:issue:`3012`).

:mod:`pcapkit.protocols.application.ngap.protocol` contains
:class:`~pcapkit.protocols.application.ngap.protocol.NGAP`,
which implements an extractor for the NG Application Protocol
(NGAP) [*]_, as specified in 3GPP TS 38.413. It is a member of the
:doc:`AP family <ap>`, whose page gives the decoding, the data models and the
limitations its members share; its procedure codes and protocol IE IDs resolve to
:class:`~pcapkit.const.ngap.procedure_code.ProcedureCode` and
:class:`~pcapkit.const.ngap.protocol_ie.ProtocolIE`.

NGAP is the control plane between a 5G RAN node (gNB or ng-eNB) and an AMF.
It runs over SCTP and is named by the DATA or I-DATA chunk's *payload
protocol identifier* rather than by a port, so :class:`NGAP` is registered on
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>` under
PPID 60
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_NG_Application_Protocol`);
see
:func:`pcapkit.foundation.registry.protocols.transport.register_sctp`.

.. versionchanged:: 1.11.0

   The extra is ``asn1``, renamed from ``NGAP`` with no alias (:ref:`extras`,
   :issue:`3659`). PPID 66, whose payload is a DTLS record, dispatches to
   :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`, where it was
   registered to :class:`~pcapkit.protocols.application.ngap.protocol.NGAP` and fell
   back to :class:`~pcapkit.protocols.misc.raw.protocol.Raw` (:issue:`2971`).

.. autoclass:: pcapkit.protocols.application.ngap.protocol.NGAP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/NG_Application_Protocol
