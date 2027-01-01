EAP - Extensible Authentication Protocol
========================================

.. module:: pcapkit.protocols.link.eap
.. module:: pcapkit.protocols.link.eap.protocol

:mod:`pcapkit.protocols.link.eap.protocol` contains
:class:`~pcapkit.protocols.link.eap.protocol.EAP`,
which implements the extractor for the Extensible Authentication Protocol
(EAP) [*]_ packet of :rfc:`3748`, whose structure is:

.. table::

   ====== ===== ===================== =========================================
   Octets Bits  Name                  Description
   ====== ===== ===================== =========================================
   0          0 ``eap.code``          Code
   ------ ----- --------------------- -----------------------------------------
   1          8 ``eap.identifier``    Identifier
   ------ ----- --------------------- -----------------------------------------
   2         16 ``eap.length``        Length of the packet
   ------ ----- --------------------- -----------------------------------------
   4         32 ``eap.type``          Type (Request and Response)
   ------ ----- --------------------- -----------------------------------------
   5         40 ``eap.data``          Type-Data, or Data
   ====== ===== ===================== =========================================

:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` and, at protocol ``0xC227``,
:class:`~pcapkit.protocols.link.ppp.protocol.PPP` carry it, and it parses on its own
from the octets of an EAP packet, as another carrier, such as a RADIUS EAP-Message,
hands them over. The
Type-Data of the Identity, Notification, OTP and GTC Types is read as text, that of
the Legacy Nak, MD5-Challenge and Expanded Types by its format
(:rfc:`3748#section-5`), and any other as octets, as is one its decoder refuses. The
octets past the Length are the trailer, which :rfc:`3748#section-4.1` ignores as
padding.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.link.eap.protocol.EAP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __type__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: code

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_type
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _check_type_data
   .. automethod:: _lookup_type
   .. automethod:: _read_type_unknown
   .. automethod:: _read_type_text
   .. automethod:: _read_type_nak
   .. automethod:: _read_type_md5_challenge
   .. automethod:: _read_type_expanded
   .. automethod:: _make_type_unknown
   .. automethod:: _make_type_text
   .. automethod:: _make_type_nak
   .. automethod:: _make_type_md5_challenge
   .. automethod:: _make_type_expanded
   .. automethod:: _read_expanded_type
   .. automethod:: _make_expanded_type
   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.link.eap.schema

.. autoclass:: pcapkit.protocols.link.eap.schema.EAP
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.link.eap.schema.eap_has_type
.. autofunction:: pcapkit.protocols.link.eap.schema.eap_data_length

Data Models
-----------

.. module:: pcapkit.protocols.link.eap.data

.. autoclass:: pcapkit.protocols.link.eap.data.EAP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.eap.data.TypeData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.eap.data.Text
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.eap.data.Nak
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.eap.data.MD5Challenge
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.eap.data.Expanded
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.eap.data.ExpandedType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.eap.data.ExpandedNak
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.link.eap.const

.. autodata:: pcapkit.protocols.link.eap.const.EXPANDED_NAK
   :no-value:
.. autodata:: pcapkit.protocols.link.eap.const.TEXT_RULES
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.link.eap.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.link.eap.mimic.MIMIC_RULES
   :no-value:

.. _mimic-mode-eap:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. Wireshark's and Scapy's
dissectors read EAP at EtherType ``0x888E``, and DPKT's reads none: its
``Ethernet._unpack_data`` keeps the payload of an EtherType ``_typesw`` holds no
class for as octets (:file:`dpkt/ethernet.py`).

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - EAP, a Length below 4, :meth:`EAP.read
       <pcapkit.protocols.link.eap.protocol.EAP.read>`
     - unset
     - it is read on with no Type and no data, the octets past the first four
       its trailer, and warned of, and refused on construction, as the Length
       counts the Code, Identifier and Length fields (:rfc:`3748#section-4`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_eap`` flags it with ``ei_eap_bad_length`` and
       reads on, but a Request or a Response with no octet past the first four
       is refused, as ``dissect_eap`` reads its Type from that octet and throws
       (:file:`dissectors/packet-eap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no EAP dissector
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``EAP`` checks no
       Length, but one of a Code other than Success and Failure with no octet
       past the first four is refused, as ``EAP`` reads a Type from that octet
       and fails, leaving ``Raw`` (:file:`scapy/layers/eap.py`)
   * - EAP, a Request or a Response with no Type, :meth:`EAP.read
       <pcapkit.protocols.link.eap.protocol.EAP.read>`
     - unset
     - it is read on with no data and warned of, and refused on construction,
       as each carries a Type (:rfc:`3748#section-4.1`)
   * -
     - ``wireshark``
     - it is read and built silently where an octet follows the Length, as
       ``dissect_eap`` reads a Type from it, which :mod:`pcapkit` does not
       follow, as that octet is outside the Length, so the trailer's
       (:rfc:`3748#section-4.1`); it is refused where none does, as
       ``dissect_eap`` then throws (:file:`dissectors/packet-eap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no EAP dissector
   * -
     - ``scapy``
     - as ``wireshark``, as Scapy 2.8.0's ``EAP`` reads a Type from that octet,
       and fails where there is none, leaving ``Raw``
       (:file:`scapy/layers/eap.py`)
   * - EAP, a Success or a Failure carrying data, :meth:`EAP.read
       <pcapkit.protocols.link.eap.protocol.EAP.read>`
     - unset
     - it is read on, the data kept as octets, and warned of, and refused on
       construction, as neither carries data (:rfc:`3748#section-4.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_eap`` leaves the data
       undissected and unflagged (:file:`dissectors/packet-eap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no EAP dissector
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``EAP`` reads no field
       of either past the Length and keeps the data as ``Padding``
       (:file:`scapy/layers/eap.py`)
   * - EAP, a Legacy Nak or an Expanded Nak in a Request, :meth:`EAP.read
       <pcapkit.protocols.link.eap.protocol.EAP.read>`
     - unset
     - it is read on and warned of, and refused on construction, as each is
       valid in a Response only (:rfc:`3748#section-5.3.1`,
       :rfc:`3748#section-5.3.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_eap`` reads either whatever
       the Code (:file:`dissectors/packet-eap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no EAP dissector
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``EAP`` reads the
       desired Types of a Response's Legacy Nak alone and keeps any other
       Type-Data as ``Padding`` (:file:`scapy/layers/eap.py`)
   * - EAP, a Legacy Nak or an Expanded Nak desiring no Type, or an IETF Type
       below 4, :meth:`EAP._check_type_data
       <pcapkit.protocols.link.eap.protocol.EAP._check_type_data>`
     - unset
     - it is read on and warned of, and refused on construction, as each
       desires one authentication Type or more, numbered 4 and above, or zero
       for none (:rfc:`3748#section-5.3.1`, :rfc:`3748#section-5.3.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_eap`` reads a Legacy Nak's
       first octet alone, and ``dissect_exteap`` an Expanded Nak's Vendor-Data
       as octets, both unflagged (:file:`dissectors/packet-eap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no EAP dissector
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``EAP`` reads a Legacy
       Nak's octets as ``desired_auth_types`` and keeps an Expanded Nak's as
       ``Padding`` (:file:`scapy/layers/eap.py`)
   * - EAP, a text Type-Data ending in a null where
       :data:`~pcapkit.protocols.link.eap.const.TEXT_RULES` forbids it: an
       Identity Response's, a Notification Request's, an OTP Request's or
       Response's, and a GTC Request's
     - unset
     - it is read on and warned of, and refused on construction, as none is
       null terminated (:rfc:`3748#section-5.1`, :rfc:`3748#section-5.2`,
       :rfc:`3748#section-5.5`, :rfc:`3748#section-5.6`)
   * -
     - ``wireshark``
     - as unset for an Identity Response, as ``dissect_eap_identity`` flags an
       identity that is not printable ASCII with ``ei_eap_identity_nonascii``;
       read and built silently for the others, which ``dissect_eap`` reads
       unflagged (:file:`dissectors/packet-eap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no EAP dissector
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``EAP`` keeps an Identity
       Response's ``identity`` as octets and the others' Type-Data as
       ``Padding`` (:file:`scapy/layers/eap.py`)
   * - EAP, a Notification or a GTC Request with no message, or a Notification
       Response with data, :data:`~pcapkit.protocols.link.eap.const.TEXT_RULES`
     - unset
     - it is read on and warned of, and refused on construction, as such a
       Request's message is of an octet or more, and the Response's Type-Data
       of none (:rfc:`3748#section-5.2`, :rfc:`3748#section-5.6`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_eap`` reads either unflagged
       (:file:`dissectors/packet-eap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no EAP dissector
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``EAP`` keeps the
       Type-Data of either as ``Padding`` (:file:`scapy/layers/eap.py`)
   * - EAP, a displayable message not UTF-8 where
       :data:`~pcapkit.protocols.link.eap.const.TEXT_RULES` has one: an Identity
       Request's up to its first null, and a Notification, an OTP or a GTC
       Request's
     - unset
     - it is read on, its Type-Data kept as octets, and warned of, and refused
       on construction, as a displayable message is UTF-8
       (:rfc:`3748#section-1.2`)
   * -
     - ``wireshark``
     - as unset for an Identity Request, as ``dissect_eap_identity`` flags it
       with ``ei_eap_identity_nonascii``; read and built silently for the
       others, which ``dissect_eap`` reads as ASCII unflagged
       (:file:`dissectors/packet-eap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no EAP dissector
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``EAP`` keeps an Identity
       Request's ``message`` as octets and the others' Type-Data as ``Padding``
       (:file:`scapy/layers/eap.py`)
   * - EAP, an Identity that is not printable ASCII and breaks none of the rules
       above, :meth:`EAP._check_type_data
       <pcapkit.protocols.link.eap.protocol.EAP._check_type_data>`
     - unset
     - it is read and built silently, as :rfc:`3748#section-5.1` gives an
       identity UTF-8, and a Request's a null past which it is not displayed
   * -
     - ``wireshark``
     - it warns on a parse, a rebuild and a construction, and is built, as
       ``dissect_eap_identity`` flags it with ``ei_eap_identity_nonascii`` and
       reads on. An Encrypted IMSI identity, a null, then printable ASCII whose
       second token split at commas opens ``CertificateSerialNumber=`` in any
       letter case, is read and built silently, as ``dissect_eap_identity_3gpp``
       takes it in place of the flag. :mod:`pcapkit` does not follow that
       function in decoding it by 3GPP TS 23.003, a format of 3GPP's rather than
       of :rfc:`3748`, and reads it as any other Identity
       (:file:`dissectors/packet-eap.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no EAP dissector
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0's ``EAP`` keeps an Identity's ``identity`` or
       ``message`` as octets (:file:`scapy/layers/eap.py`)

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Extensible_Authentication_Protocol
