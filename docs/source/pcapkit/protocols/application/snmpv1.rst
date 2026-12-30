SNMPv1 - Simple Network Management Protocol
===========================================

.. module:: pcapkit.protocols.application.snmpv1
.. module:: pcapkit.protocols.application.snmpv1.protocol

:mod:`pcapkit.protocols.application.snmpv1.protocol` holds
:class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`, the extractor for
the Simple Network Management Protocol of :rfc:`1157`, a member of the
:class:`~pcapkit.protocols.application.snmp.protocol.SNMP` family. Each layer is one
``Message``, its ``version`` and ``community`` and the PDU its ``data`` carries, and
each PDU shape has a data model of its own:

.. list-table::
   :header-rows: 1

   * - PDU types
     - Data model
     - Section
   * - GetRequest-PDU, GetNextRequest-PDU, GetResponse-PDU, SetRequest-PDU
     - :class:`~pcapkit.protocols.application.snmpv1.data.PDU`
     - :rfc:`1157#section-4.1.1`
   * - Trap-PDU
     - :class:`~pcapkit.protocols.application.snmpv1.data.Trap`
     - :rfc:`1157#section-4.1.6`

Each variable binding's value is an ``ObjectSyntax`` (:rfc:`1155#section-6`), whose
alternative :class:`~pcapkit.protocols.application.snmpv1.protocol.Syntax` names.

Decoding and constructing need the optional |pycrate|_ dependency
(``pip install pypcapkit[asn1]``), which ships the ASN.1 modules of :rfc:`1155` and
:rfc:`1157` compiled, at ``pycrate_asn1dir/SNMP.py``, as it does NGAP's; without it a
message behind UDP stays :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, with a
:exc:`~pcapkit.utilities.warnings.MissingExtraWarning`.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.snmpv1.protocol.SNMPv1
   :no-members:
   :show-inheritance:

   .. autoattribute:: _mimic
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length
   .. autoproperty:: type

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Utilities

   .. automethod:: _make_data

.. _mimic-mode-snmpv1:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - SNMPv1, an indefinite length or a constructed encoding of a simple type
       (:rfc:`1157#section-3.2.2`, :rfc:`1155#section-3.2.3.2`)
     - unset
     - it warns on a parse and is refused on a construction, and a rebuild keeps
       the message's octets, which ``raw`` holds
   * -
     - ``wireshark``
     - as unset, since ``dissect_snmp_VarBind`` flags an indefinite length of a
       VarBind as ``ei_snmp_varbind_has_indicator`` and a constructed value as
       ``ei_snmp_value_not_primitive_encoding``
       (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector: ``UDP.unpack`` keeps a
       datagram's payload as octets (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is refused on a parse: ``BER_len_dec`` reads an indefinite length as a
       length of zero, which leaves an ``SNMP`` layer with no field decoded and
       the message's octets as its ``Raw`` payload, and
       ``BERcodec_Object.check_type`` refuses a tag other than the primitive one,
       which leaves the datagram's payload ``Raw`` (:file:`scapy/asn1/ber.py`,
       :file:`scapy/layers/snmp.py`)
   * - SNMPv1, a GetRequest-, GetNextRequest- or SetRequest-PDU whose error-status
       or error-index is not 0 (:rfc:`1157#section-4.1.2`,
       :rfc:`1157#section-4.1.3`, :rfc:`1157#section-4.1.5`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_snmp_PDU`` reads both
       ``INTEGER`` fields with no check (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``SNMPget`` and its siblings read
       error-status as ``ASN1F_enum_INTEGER`` and error-index as ``ASN1F_INTEGER``,
       with no check (:file:`scapy/layers/snmp.py`)
   * - SNMPv1, a variable binding's Counter, Gauge or TimeTicks outside
       ``0..4294967295`` (:rfc:`1155#section-6`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently where ``dissect_snmp_VarBind`` decodes it,
       in up to eight octets, or nine with a leading zero for a Counter or
       TimeTicks, which it reads as unsigned 64-bit fields; it is as unset past
       that, as ``dissect_snmp_VarBind`` then flags the value as
       ``ei_snmp_uint_too_large``, or a Gauge, a signed 64-bit field, as
       ``ei_snmp_int_too_large``, and leaves it undecoded
       (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``BERcodec_INTEGER`` reads a value of
       any size (:file:`scapy/asn1/ber.py`)
   * - SNMPv1, a Trap-PDU's time-stamp outside ``0..4294967295``
       (:rfc:`1155#section-6`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently: ``dissect_snmp_TimeTicks`` checks it with
       ``dissect_ber_constrained_integer``, whose 32-bit signed bounds turn the
       maximum 4294967295 into ``-1``, which ``ber_check_value`` takes as no
       maximum; it is as unset where ``dissect_ber_integer64`` reads its octets,
       up to eight, or nine with a leading zero, as a negative 64-bit integer, the
       top of its 64 bits set, which ``ber_check_value`` flags as
       ``ei_ber_size_constraint_value`` (:file:`epan/dissectors/packet-snmp.c`,
       :file:`epan/dissectors/packet-ber.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``BERcodec_INTEGER`` reads a value of
       any size (:file:`scapy/asn1/ber.py`)
   * - SNMPv1, an IpAddress of other than four octets, the Trap-PDU's agent-addr
       among them (:rfc:`1155#section-3.2.3.2`)
     - unset
     - it warns on a parse and is refused on a construction, and the address is
       kept as :class:`bytes`
   * -
     - ``wireshark``
     - as unset, since ``ber_proto_tree_add_item`` flags an agent-addr of
       another length as ``ei_ber_error_length``
       (:file:`epan/dissectors/packet-ber.c`); it reads a variable binding's
       IpAddress of any length, which :mod:`pcapkit` does not follow, as
       :rfc:`1155#section-3.2.3.2` gives both the same four octets
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is refused on a parse, as ``BERcodec_IPADDRESS.do_dec`` fails on other
       than four octets (:file:`scapy/asn1/ber.py`), which leaves the datagram's
       payload ``Raw``

The same departure holds for the first site: Wireshark reads an indefinite length
outside a VarBind, and a constructed OCTET STRING outside a variable binding's
value, silently, which :mod:`pcapkit` does not follow, as
:rfc:`1157#section-3.2.2` restricts the whole message to the definite form and
:rfc:`1155#section-3.2.3.2` every simple type to the primitive one.

Known Limitations
-----------------

* **A non-minimal INTEGER or OBJECT IDENTIFIER is not reported.** |pycrate|_ reads
  one without complaint, so it is kept in ``raw`` and rebuilds byte for byte, but no
  warning names it.
* **Only the PDUs of trivial authentication are read.** :rfc:`1157#section-4.1`
  types a message's ``data`` as ``ANY`` so that an authentication scheme may wrap
  the PDU; only the unwrapped ``PDUs`` it defines is read, and anything else is
  refused as malformed.

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.protocols.application.snmpv1.protocol._message

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.snmpv1.protocol.Syntax
   :members:
   :show-inheritance:

.. autodata:: pcapkit.protocols.application.snmpv1.protocol._MESSAGE
   :no-value:

.. autodata:: pcapkit.protocols.application.snmpv1.protocol._MESSAGE_LOCK
   :no-value:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.snmpv1.schema

.. autoclass:: pcapkit.protocols.application.snmpv1.schema.SNMPv1
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.snmpv1.data

.. autoclass:: pcapkit.protocols.application.snmpv1.data.SNMPv1
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmpv1.data.PDU
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmpv1.data.Trap
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmpv1.data.VarBind
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmpv1.data.Value
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.snmpv1.const

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.application.snmpv1.const.SNMPV1_MIMIC`` and
   ``pcapkit.protocols.application.snmpv1.const.SNMPV1_MIMIC_INT64``, no longer defined
   or exported there; import
   :data:`pcapkit.protocols.application.snmpv1.mimic.SNMPV1_MIMIC` and
   :data:`pcapkit.protocols.application.snmpv1.mimic.SNMPV1_WIRESHARK_INT64`
   (:issue:`4338`).

.. autodata:: pcapkit.protocols.application.snmpv1.const.SNMPV1_VERSION

.. autodata:: pcapkit.protocols.application.snmpv1.const.SNMPV1_UINT32_MAX

.. autodata:: pcapkit.protocols.application.snmpv1.const.SNMPV1_ADDRESS_LENGTH

.. autodata:: pcapkit.protocols.application.snmpv1.const.SNMPV1_SIMPLE_SYNTAX
   :no-value:

.. autodata:: pcapkit.protocols.application.snmpv1.const.SNMPV1_SYNTAX_TYPES
   :no-value:

.. autodata:: pcapkit.protocols.application.snmpv1.const.SNMPV1_PDU_FIELDS
   :no-value:

.. autodata:: pcapkit.protocols.application.snmpv1.const.SNMPV1_TRAP_FIELDS
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.snmpv1.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.snmpv1.mimic.MIMIC_RULES
   :no-value:

.. autodata:: pcapkit.protocols.application.snmpv1.mimic.SNMPV1_MIMIC
   :no-value:

.. autodata:: pcapkit.protocols.application.snmpv1.mimic.SNMPV1_WIRESHARK_INT64

.. autofunction:: pcapkit.protocols.application.snmpv1.mimic._range_site

