SNMP - Simple Network Management Protocol
=========================================

.. module:: pcapkit.protocols.application.snmp
.. module:: pcapkit.protocols.application.snmp.protocol

:mod:`pcapkit.protocols.application.snmp.protocol` contains
:class:`~pcapkit.protocols.application.snmp.protocol.SNMP`, an abstract base class for
the Simple Network Management Protocol family [*]_, and
:func:`~pcapkit.protocols.application.snmp.protocol.load_pycrate`, which loads the
ASN.1 decoder its members use. The concrete versions live in modules of their own:

.. list-table::
   :header-rows: 1

   * - ``version``
     - Class
     - Specification
   * - 0
     - :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`
     - :rfc:`1157`

Every version's message is a BER-encoded ``SEQUENCE`` opening with its ``version``
``INTEGER`` (:rfc:`1157#section-4`, :rfc:`1901#section-3`, :rfc:`3412#section-6`), so
the base parses that much alone, with |pycrate|_'s BER codec, and gives the member
it names. Reading it needs the optional |pycrate|_ dependency
(``pip install pypcapkit[asn1]``); without it a message behind UDP stays
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, with a
:exc:`~pcapkit.utilities.warnings.MissingExtraWarning`.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.snmp.protocol.SNMP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: alias
   .. autoproperty:: info_name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: from_data
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__
   .. automethod:: __init__
   .. automethod:: __new__

   .. rubric:: Utilities

   .. automethod:: _version_of
   .. automethod:: _member_of_version
   .. automethod:: _construction_member
   .. automethod:: _check_version
   .. automethod:: _make_version

Versions Not Implemented
------------------------

**SNMPv2c** (``version`` 1, :rfc:`1901`, with the PDUs of :rfc:`3416` and the
transport mappings of :rfc:`3417`) and **SNMPv3** (``version`` 3, :rfc:`3412`, with
the User-based Security Model of :rfc:`3414`) are not implemented. |pycrate|_ 0.8.1
ships the ASN.1 modules of :rfc:`1155` and :rfc:`1157` alone, at
``pycrate_asn1dir/SNMP.py``, and :issue:`3106` rules out a BER decoder of this
package's own, so a message of either is refused, as for any version no member
reads, and stays :class:`~pcapkit.protocols.misc.raw.protocol.Raw` behind UDP. An
SNMPv3 message whose ``scopedPDU`` is encrypted (:rfc:`3414#section-1.6`) would stay
so once SNMPv3 is a member too, as no key is known to decrypt it.

Version Dispatch
----------------

Parsing octets through the base, or building it from fields, gives the member its
``version`` keyword names; without it, octets give the one their ``version`` names,
and fields are refused, since no field picks a member (:issue:`2574`). Parsing a
member, ``version`` must be its own (:issue:`2840`).
:meth:`~pcapkit.protocols.application.snmp.protocol.SNMP._member_of_version` maps
``0`` to :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` and refuses
any other version, for that keyword, for the octets and for the data
:meth:`~pcapkit.protocols.application.snmp.protocol.SNMP.from_data` is handed. UDP
ports 161 and 162, where an agent takes requests and a manager takes traps
(:rfc:`1157#section-4`), bind the base, which makes the switch.

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.protocols.application.snmp.protocol.load_pycrate

Auxiliary Data
--------------

.. autodata:: pcapkit.protocols.application.snmp.protocol._MEMBERS
   :no-value:

.. autodata:: pcapkit.protocols.application.snmp.protocol._PYCRATE
   :no-value:

.. autodata:: pcapkit.protocols.application.snmp.protocol._PYCRATE_LOCK
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Simple_Network_Management_Protocol
