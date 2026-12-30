SNMP - Simple Network Management Protocol
=========================================

.. module:: pcapkit.protocols.application.snmp
.. module:: pcapkit.protocols.application.snmp.protocol

:mod:`pcapkit.protocols.application.snmp.protocol` contains
:class:`~pcapkit.protocols.application.snmp.protocol.SNMP`, an abstract base class for
the Simple Network Management Protocol family [*]_,
:func:`~pcapkit.protocols.application.snmp.protocol.load_pycrate`, which loads the
ASN.1 decoder its members use, and what reads and makes the PDUs of :rfc:`3416`,
which SNMPv2c and SNMPv3 share. The concrete versions live in modules of their own:

.. list-table::
   :header-rows: 1

   * - ``version``
     - Class
     - Specification
   * - 0
     - :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`
     - :rfc:`1157`
   * - 1
     - :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`
     - :rfc:`1901`, :rfc:`3416`, :rfc:`3417`
   * - 3
     - :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3`
     - :rfc:`3412`, :rfc:`3414`, :rfc:`3416`, :rfc:`3417`

Every version's message is a BER-encoded ``SEQUENCE`` opening with its ``version``
``INTEGER`` (:rfc:`1157#section-4`, :rfc:`1901#section-3`, :rfc:`3412#section-6`), so
the base parses that much alone, with |pycrate|_'s BER codec, and gives the member
it names. Reading it needs the optional |pycrate|_ dependency
(``pip install pypcapkit[asn1]``); without it a message behind UDP stays
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, with a
:exc:`~pcapkit.utilities.warnings.MissingExtraWarning`.

|pycrate|_ ships the ASN.1 modules of :rfc:`1155` and :rfc:`1157` alone, so those of
SNMPv2c and SNMPv3 are compiled by its ``pycrate_asn1c`` into
:mod:`pcapkit.protocols.application.snmp.asn1`, beside their sources
(:issue:`3688`), and decoded with the same codec.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.snmp.protocol.SNMP
   :no-members:
   :show-inheritance:

   .. autoattribute:: _mimic
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: alias
   .. autoproperty:: info_name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
   .. automethod:: from_data

   .. rubric:: Data Models

   .. automethod:: __length_hint__
   .. automethod:: __init__
   .. automethod:: __new__

   .. rubric:: Utilities

   .. automethod:: _version_of
   .. automethod:: _make_version
   .. automethod:: _make_string
   .. automethod:: _read_enum
   .. automethod:: _make_enum
   .. automethod:: _make_integer
   .. automethod:: _make_oid
   .. automethod:: _read_components
   .. automethod:: _read_address
   .. automethod:: _make_address
   .. automethod:: _check_encoding
   .. automethod:: _read_pdu
   .. automethod:: _make_pdu
   .. automethod:: _read_pdu_layout
   .. automethod:: _check_pdu
   .. automethod:: _check_value
   .. automethod:: _check_range
   .. automethod:: _check_oid
   .. automethod:: _read_value
   .. automethod:: _make_varbinds
   .. automethod:: _make_value
   .. automethod:: _member_of_version
   .. automethod:: _construction_member
   .. automethod:: _check_version

Version Dispatch
----------------

Parsing octets through the base, or building it from fields, gives the member its
``version`` keyword names; without it, octets give the one their ``version`` names,
and fields are refused, since no field picks a member (:issue:`2574`). Parsing a
member, ``version`` must be its own (:issue:`2840`).
:meth:`~pcapkit.protocols.application.snmp.protocol.SNMP._member_of_version` maps
``0`` to :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`, ``1`` to
:class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c` and ``3`` to
:class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3`, and refuses any
other version, for that keyword, for the octets and for the data
:meth:`~pcapkit.protocols.application.snmp.protocol.SNMP.from_data` is handed: ``2``,
the SNMPv2u of :rfc:`1910`, among them, which no member reads. UDP ports 161 and
162, where an agent takes requests and a manager takes traps
(:rfc:`1157#section-4`, :rfc:`3417#section-3`), bind the base, which makes the
switch.

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.protocols.application.snmp.protocol.load_pycrate

.. autofunction:: pcapkit.protocols.application.snmp.protocol._unbounded

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.snmp.protocol.ValueType
   :members:
   :show-inheritance:

.. autodata:: pcapkit.protocols.application.snmp.protocol._MEMBERS
   :no-value:

.. autodata:: pcapkit.protocols.application.snmp.protocol._PYCRATE
   :no-value:

.. autodata:: pcapkit.protocols.application.snmp.protocol._PYCRATE_LOCK
   :no-value:

Data Models
-----------

.. module:: pcapkit.protocols.application.snmp.data

The PDUs of :rfc:`3416#section-3`, which SNMPv2c and SNMPv3 carry.

.. autoclass:: pcapkit.protocols.application.snmp.data.PDU
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmp.data.BulkPDU
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmp.data.VarBind
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.snmp.data.Value
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.snmp.const

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.application.snmp.const.SNMP_MIMIC`` and
   ``pcapkit.protocols.application.snmp.const.SNMP_MIMIC_INT64``, no longer defined or
   exported there; import :data:`pcapkit.protocols.application.snmp.mimic.SNMP_MIMIC`
   and :data:`pcapkit.protocols.application.snmp.mimic.SNMP_WIRESHARK_INT64`
   (:issue:`4338`).

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_INT32_MIN

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_INT32_MAX

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_UINT32_MAX

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_UINT64_MAX

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_MAX_BINDINGS

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_STRING_MAX

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_ADDRESS_LENGTH

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_OID_ARCS

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_SIMPLE_SYNTAX
   :no-value:

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_NULL_SYNTAX
   :no-value:

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_VALUE_TYPES
   :no-value:

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_PDU_FIELDS
   :no-value:

.. autodata:: pcapkit.protocols.application.snmp.const.SNMP_BULK_FIELDS
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.snmp.mimic

.. versionadded:: 1.13.0

It builds no ``MIMIC_RULES`` of its own: it holds the PDU's verdicts and the engine
fact the members' ``mimic`` modules use to build and pick theirs.

.. autodata:: pcapkit.protocols.application.snmp.mimic.SNMP_MIMIC
   :no-value:

.. autodata:: pcapkit.protocols.application.snmp.mimic.SNMP_WIRESHARK_INT64

.. autofunction:: pcapkit.protocols.application.snmp.mimic._integer_site
.. autofunction:: pcapkit.protocols.application.snmp.mimic._range_site

Vendored ASN.1 Modules
----------------------

.. module:: pcapkit.protocols.application.snmp.asn1
.. module:: pcapkit.protocols.application.snmp.asn1._snmp

:mod:`pcapkit.protocols.application.snmp.asn1._snmp` is the module |pycrate|_'s
``pycrate_asn1c`` 0.8.1 compiles from the ASN.1 of SNMPv2c and SNMPv3, kept
verbatim beside its sources in ``IETF_SNMP/``. Each source is its section as
published, but for what a ``-- pycrate:`` comment at its head names:

.. list-table::
   :header-rows: 1

   * - Source
     - Specification
     - Edit
   * - ``COMMUNITY-BASED-SNMPv2.asn``
     - :rfc:`1901#section-3`
     - the stray brace closing ``Message``, commented out
   * - ``SNMPv2-PDU.asn``
     - :rfc:`3416#section-3`
     - its verified erratum 2757 applied, and ``VarBind``'s unnamed ``CHOICE``
       named ``valueType``, as Wireshark's ``snmp.asn`` names it
   * - ``SNMPv3MessageSyntax.asn``
     - :rfc:`3412#section-6`
     - none
   * - ``USMSecurityParametersSyntax.asn``
     - :rfc:`3414#section-2.4`
     - none

The ``SNMPv2-TM`` of :rfc:`3417` defines macros and no type, so it is not
compiled; the members check the encoding rules of its section 8. The module is
compiled, from that directory, by:

.. code-block:: shell

   pycrate_asn1compile.py -i IETF_SNMP/COMMUNITY-BASED-SNMPv2.asn \
       IETF_SNMP/SNMPv2-PDU.asn IETF_SNMP/SNMPv3MessageSyntax.asn \
       IETF_SNMP/USMSecurityParametersSyntax.asn -o _snmp

It imports |pycrate|_ at its head, so it is private, and
:func:`~pcapkit.protocols.application.snmp.protocol.load_pycrate` imports it only
where |pycrate|_ is installed. The modules are to be offered to |pycrate|_
upstream, after which this copy can be dropped for ``pycrate_asn1dir``'s.

The compiler's output carries no licence header, as ``pycrate_asn1dir``'s modules
carry none. :rfc:`3412`, :rfc:`3414` and :rfc:`3416` carry the Internet Society's
notice of 2002, which each source and
:mod:`pcapkit.protocols.application.snmp.asn1`'s docstring repeat, as it asks of a
derivative work; :rfc:`1901` carries none.

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Simple_Network_Management_Protocol
