AP - 3GPP Application Protocols
===============================

.. module:: pcapkit.protocols.application.ap
.. module:: pcapkit.protocols.application.ap.protocol

:mod:`pcapkit.protocols.application.ap.protocol` holds
:class:`~pcapkit.protocols.application.ap.protocol.AP`, the abstract base of the
3GPP radio access network application protocols and of O-RAN's E2AP, and what
they share: :func:`load_pycrate`, which loads their ASN.1 decoder, the structural
conversion of its value tree, and the enumerations :class:`PDUKind` and
:class:`Criticality`.

Each member runs over SCTP and is named by the DATA or I-DATA chunk's *payload
protocol identifier* rather than by a port, so it is registered on
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
under the PPIDs IANA assigns it
(:class:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier`):

.. list-table::
   :header-rows: 1

   * - PPID
     - Class
     - Specification
   * - 18
     - :class:`~pcapkit.protocols.application.s1ap.protocol.S1AP`
     - 3GPP TS 36.413
   * - 19
     - :class:`~pcapkit.protocols.application.rua.protocol.RUA`
     - 3GPP TS 25.468
   * - 20
     - :class:`~pcapkit.protocols.application.hnbap.protocol.HNBAP`
     - 3GPP TS 25.469
   * - 25
     - :class:`~pcapkit.protocols.application.nbap.protocol.NBAP`
     - 3GPP TS 25.433
   * - 27
     - :class:`~pcapkit.protocols.application.x2ap.protocol.X2AP`
     - 3GPP TS 36.423
   * - 31
     - :class:`~pcapkit.protocols.application.sabp.protocol.SABP`
     - 3GPP TS 25.419
   * - 42
     - :class:`~pcapkit.protocols.application.rna.protocol.RNA`
     - 3GPP TS 25.471
   * - 43
     - :class:`~pcapkit.protocols.application.m2ap.protocol.M2AP`
     - 3GPP TS 36.443
   * - 44
     - :class:`~pcapkit.protocols.application.m3ap.protocol.M3AP`
     - 3GPP TS 36.444
   * - 58
     - :class:`~pcapkit.protocols.application.xwap.protocol.XwAP`
     - 3GPP TS 36.463
   * - 60
     - :class:`~pcapkit.protocols.application.ngap.protocol.NGAP`
     - 3GPP TS 38.413
   * - 61
     - :class:`~pcapkit.protocols.application.xnap.protocol.XnAP`
     - 3GPP TS 38.423
   * - 62
     - :class:`~pcapkit.protocols.application.f1ap.protocol.F1AP`
     - 3GPP TS 38.473
   * - 64
     - :class:`~pcapkit.protocols.application.e1ap.protocol.E1AP`
     - 3GPP TS 38.463
   * - 70, 71, 72
     - :class:`~pcapkit.protocols.application.e2ap.protocol.E2AP`
     - O-RAN.WG3.E2AP

A DATA or I-DATA chunk that names one carries exactly one PDU of it, encoded in
**aligned PER** (ALIGNED PACKED ENCODING RULES, :abbr:`APER`). The whole payload
is the encoding, with no header or framing of its own, so none of its structure
is visible until an ASN.1 decoder has run over it.

Decoding therefore needs the optional |pycrate|_ dependency
(``pip install pypcapkit[asn1]``). Without it a payload degrades as an
unregistered PPID's would, because
:meth:`~pcapkit.protocols.protocol.Protocol._import_next_layer`, which
:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` inherits, is wrapped in
:func:`~pcapkit.corekit.decorators.beholder` and falls back to
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

.. versionadded:: 1.12.0

   The family, with :class:`~pcapkit.protocols.application.ngap.protocol.NGAP`'s
   decoder, conversion, enumerations, header schema and data models, which moved
   here with no alias (:issue:`3012`).

.. autoclass:: pcapkit.protocols.application.ap.protocol.AP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __asn1__
      :no-value:
   .. autoattribute:: __procedure__
      :no-value:
   .. autoattribute:: __ie__
      :no-value:
   .. autoattribute:: __kind__

   .. rubric:: Properties

   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _load_pdu
   .. automethod:: _read_pdu
   .. automethod:: _make_pdu
   .. automethod:: _read_ies
   .. automethod:: _read_ie

Decoder Dependency
------------------

|pycrate|_ is used rather than a PER codec of our own. It **ships every member
already compiled**, at ``pycrate_asn1dir/<member>.py``, so the ASN.1 sources do
not have to be vendored here and tracked across releases; and it is **pure
Python**, with no compiled extension to build on any platform. Decoding costs
0.15 ms per NGAP PDU, the same order as :mod:`pcapkit`'s own per-packet cost, so
the generic strategy below is not paying for the convenience.

Generic Conversion
------------------

The decoded value tree is mapped into :class:`~pcapkit.corekit.infoclass.Info`
objects **structurally**, by ASN.1 shape rather than by procedure:

==========================================================  ========================================================
ASN.1 / |pycrate|_ shape                                    :mod:`pcapkit` model
==========================================================  ========================================================
``SEQUENCE`` / ``SET`` (a dict)                             :class:`~pcapkit.protocols.application.ap.data.Sequence`
``SEQUENCE OF`` (a list)                                    :obj:`list`
``CHOICE`` / open type                                      :class:`~pcapkit.protocols.application.ap.data.Choice`
``BIT STRING``                                              :class:`~pcapkit.protocols.application.ap.data.BitString`
``INTEGER``, ``OCTET STRING``, ``ENUMERATED``, ``BOOLEAN``  kept as :obj:`int`, :obj:`bytes`, :obj:`str`, :obj:`bool`
==========================================================  ========================================================

That is a deliberate trade: every elementary procedure and protocol IE
decodes, and a new release of a specification needs no code change here, at the
cost of per-IE typing, so an IE's value is reported in the specification's own
shape. The PDU kind, procedure code, criticality, message type name and IE list
are first-class fields on :class:`~pcapkit.protocols.application.ap.data.AP`
regardless.

Known Limitations
-----------------

* **A member over DTLS over SCTP is not decoded as that member.**
  :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
  dispatches PPIDs 66 to 69, NGAP, XnAP, F1AP and E1AP over DTLS, to
  :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`, which decodes the
  handshake and keeps the ``application_data`` record carrying the PDU as
  ciphertext.
* **The specification version is that of the installed decoder, not this
  package's.** Each member's procedure code and protocol IE enumerations under
  :mod:`pcapkit.const` were generated from the ``<member>_Constants`` of
  |pycrate|_ 0.8.1, so a newer specification in |pycrate|_ decodes values they
  do not name. Such a value resolves to a non-registering member called
  ``Unassigned`` rather than failing or adding a member to the enumeration --
  see :meth:`pcapkit.corekit.enum.EnumRegistry._unregistered_member`.
* **A PDU over a fragmented SCTP association is not reassembled here.** A DATA
  or I-DATA chunk is decoded on its own, so a PDU split across chunks by SCTP
  fragmentation fails to decode, and a later I-DATA fragment, which carries no
  PPID, is kept raw. ``Extractor(fin, reassembly=['sctp'])`` reassembles the
  message (:class:`~pcapkit.foundation.reassembly.sctp.reassembly.SCTP`), and
  :func:`~pcapkit.foundation.analysis.sctp.sctp_message` decodes it.
* **Private IEs** (``PrivateMessage``) **carry no schema.** Their contents are
  vendor defined, so the generic conversion reports whatever ASN.1 shape the
  encoding declares and cannot name the fields.

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.protocols.application.ap.protocol.load_pycrate

.. autofunction:: pcapkit.protocols.application.ap.protocol._convert

.. autofunction:: pcapkit.protocols.application.ap.protocol._revert

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.ap.protocol.PDUKind
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ap.protocol.Criticality
   :members:
   :show-inheritance:

.. autodata:: pcapkit.protocols.application.ap.protocol._PYCRATE
   :no-value:

.. autodata:: pcapkit.protocols.application.ap.protocol._PYCRATE_LOCK
   :no-value:

.. autodata:: pcapkit.protocols.application.ap.protocol._PDU_LOCK
   :no-value:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ap.schema

.. autoclass:: pcapkit.protocols.application.ap.schema.AP
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.ap.data

.. autoclass:: pcapkit.protocols.application.ap.data.AP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ap.data.IE
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ap.data.Choice
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ap.data.BitString
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ap.data.Sequence
   :members:
   :show-inheritance:
