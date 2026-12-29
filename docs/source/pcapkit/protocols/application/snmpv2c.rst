SNMPv2c - Community-based SNMPv2
================================

.. module:: pcapkit.protocols.application.snmpv2c
.. module:: pcapkit.protocols.application.snmpv2c.protocol

:mod:`pcapkit.protocols.application.snmpv2c.protocol` holds
:class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`, the extractor for
the Community-based SNMPv2 of :rfc:`1901`, a member of the
:class:`~pcapkit.protocols.application.snmp.protocol.SNMP` family. Each layer is one
``Message``, its ``version`` and ``community`` and the PDU its ``data`` carries, one
of the PDUs of :rfc:`3416#section-3`, which SNMPv3 shares:

.. list-table::
   :header-rows: 1

   * - PDU types
     - Data model
   * - GetRequest-PDU, GetNextRequest-PDU, Response-PDU, SetRequest-PDU,
       InformRequest-PDU, SNMPv2-Trap-PDU, Report-PDU
     - :class:`~pcapkit.protocols.application.snmp.data.PDU`
   * - GetBulkRequest-PDU
     - :class:`~pcapkit.protocols.application.snmp.data.BulkPDU`

Each variable binding's value is one of ``ObjectSyntax``, ``unSpecified`` or an
exception (:rfc:`3416#section-3`), whose alternative
:class:`~pcapkit.protocols.application.snmp.protocol.ValueType` names.

Decoding and constructing need the optional |pycrate|_ dependency
(``pip install pypcapkit[asn1]``), with the ASN.1 modules
:mod:`pcapkit.protocols.application.snmp.asn1` compiles from :rfc:`1901` and
:rfc:`3416`; without it a message behind UDP stays
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, with a
:exc:`~pcapkit.utilities.warnings.MissingExtraWarning`.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c
   :no-members:
   :show-inheritance:

   .. autoattribute:: _mimic
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: type

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Utilities

   .. automethod:: _make_data

.. _mimic-mode-snmpv2c:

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
   * - SNMPv2c, an indefinite length or a constructed encoding of a simple type
       (:rfc:`3417#section-8`)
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
     - it is refused on a parse, as for SNMPv1, which the same ``SNMP`` layer
       reads: ``BER_len_dec`` reads an indefinite length as a length of zero, and
       ``BERcodec_Object.check_type`` refuses a tag other than the primitive one
       (:file:`scapy/asn1/ber.py`, :file:`scapy/layers/snmp.py`)
   * - SNMPv2c, a PDU's request-id outside ``-2147483648..2147483647`` or
       error-index outside ``0..2147483647``, but a GetBulkRequest-PDU's
       (:rfc:`3416#section-3`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently where ``dissect_snmp_T_request_id`` and
       ``dissect_snmp_INTEGER`` read it, with ``dissect_ber_integer``, which
       checks no range, in up to eight octets, or nine with a leading zero; it
       is as unset past that, which ``dissect_ber_integer64`` flags as
       ``ei_ber_error_length`` (:file:`epan/dissectors/packet-snmp.c`,
       :file:`epan/dissectors/packet-ber.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``SNMPget`` and its siblings read both as
       ``ASN1F_INTEGER``, which ``BERcodec_INTEGER`` decodes at any size
       (:file:`scapy/layers/snmp.py`, :file:`scapy/asn1/ber.py`)
   * - SNMPv2c, a GetBulkRequest-PDU's request-id outside
       ``-2147483648..2147483647``, or non-repeaters or max-repetitions outside
       ``0..2147483647`` (:rfc:`3416#section-3`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - as unset, since ``dissect_snmp_Integer32`` and
       ``dissect_snmp_INTEGER_0_2147483647`` read them with
       ``dissect_ber_constrained_integer``, which flags a value past its range as
       ``ei_ber_size_constraint_value`` (:file:`epan/dissectors/packet-snmp.c`,
       :file:`epan/dissectors/packet-ber.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``SNMPbulk`` reads all three as
       ``ASN1F_INTEGER`` (:file:`scapy/layers/snmp.py`)
   * - SNMPv2c, a variable binding's Integer32 outside ``-2147483648..2147483647``
       (:rfc:`3416#section-3`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - as unset, since ``dissect_snmp_VarBind`` reads an Integer32 in up to four
       octets, and flags one in more, the only way past its range, as
       ``ei_snmp_varbind_wrong_length_value`` (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``SNMPvarbind`` reads its value as
       ``ASN1F_field``, which ``BERcodec_INTEGER`` decodes at any size
       (:file:`scapy/layers/snmp.py`, :file:`scapy/asn1/ber.py`)
   * - SNMPv2c, a variable binding's Counter32, TimeTicks or Unsigned32 outside
       ``0..4294967295``, or Counter64 outside ``0..18446744073709551615``
       (:rfc:`3416#section-3`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently where ``dissect_snmp_VarBind`` decodes it, in
       up to eight octets, or nine with a leading zero for a Counter32, TimeTicks
       or Counter64, which it reads as unsigned 64-bit fields; it is as unset past
       that, as ``dissect_snmp_VarBind`` then flags the value as
       ``ei_snmp_uint_too_large``, or an Unsigned32, a signed 64-bit field, as
       ``ei_snmp_int_too_large``, and leaves it undecoded
       (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``BERcodec_COUNTER32``,
       ``BERcodec_TIME_TICKS``, ``BERcodec_GAUGE32`` and ``BERcodec_COUNTER64``
       decode as ``BERcodec_INTEGER`` does, at any size (:file:`scapy/asn1/ber.py`)
   * - SNMPv2c, a variable binding's string-value past 65535 octets
       (:rfc:`3416#section-3`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_snmp_VarBind`` reads an OCTET
       STRING of any length (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``BERcodec_STRING`` reads a string of any
       length (:file:`scapy/asn1/ber.py`)
   * - SNMPv2c, a variable binding's IpAddress of other than four octets
       (:rfc:`3416#section-3`)
     - unset
     - it warns on a parse and is refused on a construction, and the address is
       kept as :class:`bytes`
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_snmp_VarBind`` reads an
       IpAddress of any length, of sixteen octets as an IPv6 address
       (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is refused on a parse, as ``BERcodec_IPADDRESS.do_dec`` fails on other
       than four octets (:file:`scapy/asn1/ber.py`), which leaves the datagram's
       payload ``Raw``
   * - SNMPv2c, a variable binding's OBJECT IDENTIFIER value of more than 128
       sub-identifiers or with one past ``4294967295``, or name of more than 128
       (:rfc:`3416#section-4.1`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_snmp_VarBind`` reads an
       OBJECT IDENTIFIER value with no check, and ``oid_get_from_encoded`` a name
       of any number of sub-identifiers (:file:`epan/dissectors/packet-snmp.c`,
       :file:`epan/oids.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``BERcodec_OID`` reads any OBJECT
       IDENTIFIER (:file:`scapy/asn1/ber.py`)
   * - SNMPv2c, a variable binding's name with a sub-identifier past
       ``4294967295`` (:rfc:`3416#section-4.1`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - as unset, since ``oid_get_from_encoded`` returns no sub-identifier for
       one past 32 bits, which ``dissect_snmp_VarBind`` flags as
       ``ei_snmp_invalid_oid`` (:file:`epan/dissectors/packet-snmp.c`,
       :file:`epan/oids.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - it is read and built silently, as ``SNMPvarbind`` reads it as
       ``ASN1F_OID`` (:file:`scapy/layers/snmp.py`)

The first site departs from Wireshark, as for SNMPv1: Wireshark reads an
indefinite length outside a VarBind, and a constructed OCTET STRING outside a
variable binding's value, silently, which :mod:`pcapkit` does not follow, as
:rfc:`3417#section-8` restricts the whole message to the definite form and every
simple type to the primitive one.

Known Limitations
-----------------

* **A non-minimal INTEGER or OBJECT IDENTIFIER is not reported.** |pycrate|_ reads
  one without complaint, so it is kept in ``raw`` and rebuilds byte for byte, but no
  warning names it.
* **SNMPv1's Trap-PDU is refused.** :rfc:`3416#section-3` marks its tag, ``[4]``,
  obsolete and defines no PDU for it, so a message carrying one is malformed;
  Wireshark reads it, as ``ei_snmp_trap_pdu_obsolete`` notes.

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.protocols.application.snmpv2c.protocol._message

Auxiliary Data
--------------

.. autodata:: pcapkit.protocols.application.snmpv2c.protocol._MESSAGE
   :no-value:

.. autodata:: pcapkit.protocols.application.snmpv2c.protocol._MESSAGE_LOCK
   :no-value:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.snmpv2c.schema

.. autoclass:: pcapkit.protocols.application.snmpv2c.schema.SNMPv2c
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.snmpv2c.data

.. autoclass:: pcapkit.protocols.application.snmpv2c.data.SNMPv2c
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.snmpv2c.const

.. autodata:: pcapkit.protocols.application.snmpv2c.const.SNMPV2C_VERSION

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.snmpv2c.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.snmpv2c.mimic.MIMIC_RULES
   :no-value:

