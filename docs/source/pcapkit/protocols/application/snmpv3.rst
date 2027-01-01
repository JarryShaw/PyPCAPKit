SNMPv3 - Simple Network Management Protocol version 3
=====================================================

.. module:: pcapkit.protocols.application.snmpv3
.. module:: pcapkit.protocols.application.snmpv3.protocol

:mod:`pcapkit.protocols.application.snmpv3.protocol` holds
:class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3`, the extractor for
the SNMP version 3 messages of :rfc:`3412`, a member of the
:class:`~pcapkit.protocols.application.snmp.protocol.SNMP` family. Each layer is one
``SNMPv3Message``:

.. list-table::
   :header-rows: 1

   * - Field
     - Data model
     - Section
   * - msgFlags
     - :class:`~pcapkit.protocols.application.snmpv3.data.Flags`
     - :rfc:`3412#section-6.4`
   * - msgSecurityParameters, where msgSecurityModel is ``3``
     - :class:`~pcapkit.protocols.application.snmpv3.data.USM`
     - :rfc:`3414#section-2.4`
   * - msgSecurityParameters of another Security Model
     - :class:`bytes`
     - :rfc:`3412#section-6.6`
   * - a plaintext msgData
     - :class:`~pcapkit.protocols.application.snmpv3.data.ScopedPDU`, whose PDU is
       one of :rfc:`3416`, as for
       :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`
     - :rfc:`3412#section-6.8`
   * - an encryptedPDU
     - :class:`bytes`
     - :rfc:`3412#section-6.7`

An encryptedPDU is kept as its octets, as no key is known to decrypt it. Decoding
and constructing need the optional |pycrate|_ dependency
(``pip install pypcapkit[asn1]``), with the ASN.1 modules
:mod:`pcapkit.protocols.application.snmp.asn1` compiles from :rfc:`3412`,
:rfc:`3414` and :rfc:`3416`; without it a message behind UDP stays
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, with a
:exc:`~pcapkit.utilities.warnings.MissingExtraWarning`.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.snmpv3.protocol.SNMPv3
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
   .. automethod:: _read_usm
   .. automethod:: _read_layout
   .. automethod:: _read_flags
   .. automethod:: _check_header
   .. automethod:: _check_usm
   .. automethod:: _make_flag
   .. automethod:: _make_parameters

.. _mimic-mode-snmpv3:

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
   * - SNMPv3, a rule of the :ref:`SNMPv2c table <mimic-mode-snmpv2c>`, broken by
       the ScopedPDU's PDU, or by the encoding of the message or its
       ``UsmSecurityParameters`` (:rfc:`3416#section-3`, :rfc:`3417#section-8`)
     - unset
     - as on that table
   * -
     - ``wireshark``
     - as on that table, as ``dissect_snmp_ScopedPDU`` reads the PDU with
       ``dissect_snmp_PDUs``, as for SNMPv2c (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector: ``UDP.unpack`` keeps a
       datagram's payload as octets (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no SNMPv3 dissector: its ``SNMP`` layer reads a
       ``community`` OCTET STRING where an ``SNMPv3Message`` holds its HeaderData,
       a SEQUENCE, which ``BERcodec_Object.check_type`` refuses, so the
       datagram's payload stays ``Raw`` (:file:`scapy/layers/snmp.py`,
       :file:`scapy/asn1/ber.py`)
   * - SNMPv3, a msgID outside ``0..2147483647``, a msgMaxSize outside
       ``484..2147483647``, or a msgSecurityModel outside ``1..2147483647``
       (:rfc:`3412#section-6`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - as unset, since ``dissect_snmp_INTEGER_0_2147483647``,
       ``dissect_snmp_INTEGER_484_2147483647`` and
       ``dissect_snmp_T_msgSecurityModel`` read them with
       ``dissect_ber_constrained_integer``, which flags a value past its range as
       ``ei_ber_size_constraint_value`` (:file:`epan/dissectors/packet-snmp.c`,
       :file:`epan/dissectors/packet-ber.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no SNMPv3 dissector
   * - SNMPv3, a msgFlags of other than one octet (:rfc:`3412#section-6`)
     - unset
     - it warns on a parse and is refused on a construction, its flags read from
       its first octet, or none, and a rebuild keeps the message's octets, which
       ``raw`` holds
   * -
     - ``wireshark``
     - as unset, since ``dissect_snmp_T_msgFlags`` reads it with
       ``dissect_ber_constrained_octet_string`` bounded by 1 and 1, which flags
       another size as ``ei_ber_size_constraint_string``
       (:file:`epan/dissectors/packet-snmp.c`, :file:`epan/dissectors/packet-ber.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no SNMPv3 dissector
   * - SNMPv3, a reserved bit of msgFlags set (:rfc:`3412#section-6.4`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_snmp_T_msgFlags`` reads the
       authFlag, privFlag and reportableFlag alone (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no SNMPv3 dissector
   * - SNMPv3, a privFlag set without the authFlag (:rfc:`3412#section-6.4`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_snmp_T_msgFlags`` takes each flag
       on its own (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no SNMPv3 dissector
   * - SNMPv3, a reportableFlag of zero for a PDU of the Confirmed Class, or of one
       for any other (:rfc:`3412#section-6.4`, :rfc:`3411#section-2.8`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_snmp_T_msgFlags`` shows the
       flag with no check against the PDU (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no SNMPv3 dissector
   * - SNMPv3, a plaintext ScopedPDU with the privFlag set, or an encryptedPDU
       without it (:rfc:`3412#section-6.7`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_snmp_ScopedPduData`` reads
       either alternative by its tag, and ``dissect_snmp_T_encryptedPDU`` decrypts
       one only where the privFlag is set (:file:`epan/dissectors/packet-snmp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no SNMPv3 dissector
   * - SNMPv3, a msgAuthoritativeEngineBoots or msgAuthoritativeEngineTime outside
       ``0..2147483647`` (:rfc:`3414#section-2.4`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - as unset, since ``dissect_snmp_T_msgAuthoritativeEngineBoots`` and
       ``dissect_snmp_T_msgAuthoritativeEngineTime`` read them with
       ``dissect_ber_constrained_integer``, which flags them as
       ``ei_ber_size_constraint_value`` (:file:`epan/dissectors/packet-snmp.c`,
       :file:`epan/dissectors/packet-ber.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no SNMPv3 dissector
   * - SNMPv3, a msgUserName past 32 octets (:rfc:`3414#section-2.4`)
     - unset
     - it warns on a parse and is refused on a construction
   * -
     - ``wireshark``
     - as unset, since ``dissect_snmp_T_msgUserName`` reads it with
       ``dissect_ber_constrained_octet_string`` bounded by 1 and 32, which flags it
       as ``ei_ber_size_constraint_string``; an empty one, which
       :rfc:`3414#section-2.4` allows, warns on a parse, a rebuild and a
       construction but is built, as it flags that too (:issue:`3354`)
       (:file:`epan/dissectors/packet-snmp.c`, :file:`epan/dissectors/packet-ber.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SNMP dissector
   * -
     - ``scapy``
     - as unset, since Scapy has no SNMPv3 dissector

Known Limitations
-----------------

* **An encryptedPDU is not decrypted**, nor a message authenticated: no key is
  known, so its octets are kept and rebuilt as they are.
* **Only the User-based Security Model's parameters are read.** Those of another
  Security Model are left to it (:rfc:`3412#section-6.6`) and kept as octets.
* **A non-minimal INTEGER or OBJECT IDENTIFIER is not reported**, as for SNMPv2c.

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.protocols.application.snmpv3.protocol._message

Auxiliary Data
--------------

.. autodata:: pcapkit.protocols.application.snmpv3.protocol._MESSAGE
   :no-value:

.. autodata:: pcapkit.protocols.application.snmpv3.protocol._MESSAGE_LOCK
   :no-value:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.snmpv3.schema

.. autoclass:: pcapkit.protocols.application.snmpv3.schema.SNMPv3
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.snmpv3.data

.. autoclass:: pcapkit.protocols.application.snmpv3.data.SNMPv3
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmpv3.data.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmpv3.data.USM
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmpv3.data.ScopedPDU
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.snmpv3.const

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.application.snmpv3.const.SNMPV3_MIMIC``, no longer defined or
   exported there; import
   :data:`pcapkit.protocols.application.snmpv3.mimic.SNMPV3_MIMIC` (:issue:`4338`).

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_VERSION

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_MAX_SIZE_MIN

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_FLAGS_LENGTH

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_AUTH_FLAG

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_PRIV_FLAG

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_REPORTABLE_FLAG

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_RESERVED_SHIFT

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_RESERVED_MAX

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_USM

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_USER_NAME_MAX

.. autodata:: pcapkit.protocols.application.snmpv3.const.SNMPV3_CONFIRMED
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.snmpv3.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.snmpv3.mimic.MIMIC_RULES
   :no-value:

.. autodata:: pcapkit.protocols.application.snmpv3.mimic.SNMPV3_MIMIC
   :no-value:

