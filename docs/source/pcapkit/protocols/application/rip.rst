RIP - Routing Information Protocol
==================================

.. module:: pcapkit.protocols.application.rip
.. module:: pcapkit.protocols.application.rip.protocol

:mod:`pcapkit.protocols.application.rip.protocol` contains
:class:`~pcapkit.protocols.application.rip.protocol.RIP`, an abstract base class for
the Routing Information Protocol family [*]_, and what reads and makes the headers
:rfc:`1582` and :rfc:`2091` add to RIPv1 and RIPv2. The concrete versions live in
modules of their own:

.. list-table::
   :header-rows: 1

   * - Version
     - Class
     - Specification
     - UDP port
   * - 1, 3 to 255
     - :class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1`
     - :rfc:`1058`, :rfc:`1582`, :rfc:`2091`
     - 520
   * - 2
     - :class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2`
     - :rfc:`2453`, :rfc:`4822`, :rfc:`1582`, :rfc:`2091`
     - 520
   * - 1
     - :class:`~pcapkit.protocols.application.ripng.protocol.RIPng`
     - :rfc:`2080`
     - 521

Every version opens with the same four octets, Command, Version and two more, but
its entries differ: a RIPv1 entry carries an address and a metric, a RIPv2 entry adds
a route tag, a mask and a next hop, or authenticates the message, and a RIPng entry
carries an IPv6 prefix. A version over 2, which IANA has not assigned [*]_, is
RIPv1's to read, the must-be-zero fields of :rfc:`1058` ignored, as
:rfc:`1058#section-3.4` has it read (:rfc:`2453#section-5`). Version 0 is refused,
and behind UDP the message is left :class:`~pcapkit.protocols.misc.raw.protocol.Raw`:
that section has it ignored, its format machine-specific, and IANA lists it as one to
discard.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.rip.protocol.RIP
   :no-members:
   :show-inheritance:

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
   .. automethod:: _member_of_version
   .. automethod:: _make_version
   .. automethod:: _rebuilt_version
   .. automethod:: _held
   .. automethod:: _check_framing
   .. automethod:: _read_extension
   .. automethod:: _make_extension
   .. automethod:: _check_update_version
   .. automethod:: _check_entries
   .. automethod:: _flag_engine
   .. automethod:: _make_mapping
   .. automethod:: _make_items
   .. automethod:: _make_address
   .. automethod:: _extension_length
   .. automethod:: _construction_member
   .. automethod:: _check_version

Version Dispatch
----------------

Parsing octets through the base, or building it from fields, gives the member its
``version`` keyword names; without it, octets give the one their Version octet, the
second, names, and fields are refused, since no field picks a member
(:issue:`2574`). Parsing a member, ``version`` must be its own (:issue:`2840`).
:meth:`~pcapkit.protocols.application.rip.protocol.RIP._member_of_version` maps
``1`` to :class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1` and ``2`` to
:class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2`, a version over ``2`` to
RIPv1 as well, as :rfc:`1058#section-3.4` has a version over 1 read by RIPv1's
specification, and refuses any other, ``0`` among them, for that keyword and for the
octets.
:meth:`~pcapkit.protocols.application.rip.protocol.RIP.from_data` picks the member
by the class of the data model it is handed, and refuses a :obj:`dict`, whose
``version`` does not tell RIPv1 from RIPng.

UDP port 520, where RIPv1 and RIPv2 send and receive (:rfc:`1058#section-3.1`,
:rfc:`2453#section-3.6`), binds the base, which makes the switch. RIPng derives from
the base by its name, as DHCPv6 does from DHCP (:ref:`protocol-family-grouping`),
but its version 1 is RIPv1's, so the octet cannot give it: UDP port 521, RIPng's
(:rfc:`2080#section-2.1`), binds
:class:`~pcapkit.protocols.application.ripng.protocol.RIPng` itself.

.. _mimic-mode-rip:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. The sites hold for RIPv1 and
RIPv2 alike; each member's own are on its page. Wireshark's dissector reads RIP at
UDP port 520 (``proto_reg_handoff_rip``, :file:`dissectors/packet-rip.c`); Scapy
2.8.0's at UDP port 520, as the source port or the destination
(:file:`scapy/layers/rip.py`); and DPKT's at none: its ``UDP`` keeps its payload as
octets, dispatching no port to its ``RIP`` (:file:`dpkt/udp.py`).

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - RIP, a Version of 0, :meth:`RIP._member_of_version
       <pcapkit.protocols.application.rip.protocol.RIP._member_of_version>`
     - unset
     - it is refused, and UDP keeps the datagram as ``Raw``, as
       :rfc:`1058#section-3.4` has it ignored, its format machine-specific, and
       IANA lists it as one to discard
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_rip``, which reads it silently, its
       entries laid out as RIPv1's (:file:`dissectors/packet-rip.c`), which
       :mod:`pcapkit` does not follow, as no layout is given for version 0 to
       read it by
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``RIP``, which reads it silently,
       its entries laid out as RIPv2's (:file:`scapy/layers/rip.py`), for the
       same reason
   * - RIP, a Version over 2, :meth:`RIP._member_of_version
       <pcapkit.protocols.application.rip.protocol.RIP._member_of_version>`
     - unset
     - it is read and built as RIPv1, as :rfc:`1058#section-3.4` has a version
       over 1 read by RIPv1's specification (:rfc:`2453#section-5`): the
       must-be-zero fields of :rfc:`1058` neither checked nor warned of and kept
       as captured, those of an :rfc:`2091` header checked as in version 1; IANA
       has assigned none of these versions
   * -
     - ``wireshark``
     - as unset, as ``dissect_rip`` reads it silently, its entries laid out as
       RIPv1's, as it does those of any version but 2
       (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0's ``RIP`` reads it silently, though it lays the
       entries out as RIPv2's, as it does those of any version
       (:file:`scapy/layers/rip.py`), where :mod:`pcapkit` reads them as RIPv1's,
       as :rfc:`1058#section-3.4` has the message read as one of version 1
   * - RIP, octets on the wire that end inside the headers or, for a command
       carrying entries, inside an entry, :meth:`RIP._check_framing
       <pcapkit.protocols.application.rip.protocol.RIP._check_framing>`
     - unset
     - it is refused, and UDP keeps the datagram as ``Raw``, as the header is 4
       octets, one of :rfc:`1582` or :rfc:`2091` 4 more, and each entry 20, one
       of a family the receiver skips among them (:rfc:`1058#section-3.1`,
       :rfc:`2453#section-4`); a capture cut, which leaves the datagram whole on
       the wire, is read as captured, as is a message parsed on its own, whose
       end of the data is a cut
   * -
     - ``wireshark``
     - as unset, as ``dissect_rip`` marks such a message malformed where one of
       the reads the last row lists runs past it. It reads silently one that
       ends after the Version and by octet 4, and one that ends inside an
       authentication entry of a type other than 2 and 3, of which it reads the
       type alone (:file:`dissectors/packet-rip.c`), which :mod:`pcapkit` does
       not follow, as either ends inside a header or an entry the RFCs give
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``RIP``, which reads on one that
       ends inside an entry, the entry kept as a ``Raw`` payload or, where it
       opens with ``0xFFFF``, as a ``RIPAuth`` short of its fields, and reads
       silently one that ends inside a header of :rfc:`1582` or :rfc:`2091`,
       which it knows none of (:file:`scapy/layers/rip.py`), for the same
       reason
   * - RIP, the header a message of :rfc:`1582` or :rfc:`2091` adds,
       :meth:`RIP._read_extension
       <pcapkit.protocols.application.rip.protocol.RIP._read_extension>`
     - unset
     - it is read from octet 4, as those RFCs lay it out, the entries after
       it: that of a Triggered Response or a Triggered Acknowledgement
       (:rfc:`1582` Section 3), and of a RIPv2 Triggered Request where octets
       other than an authentication entry follow its header (:rfc:`1582`
       Section 4), as ``trigger``; of an Update Request as ``update_request``;
       and of an Update Response or an Update Acknowledge as ``update``
       (:rfc:`2091` Section 5)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_rip``, which knows no such header and
       reads an entry every 20 octets from octet 4, so marks malformed nearly
       every message with one, as the ``_wireshark_flags`` row has it
       (:file:`dissectors/packet-rip.c`), which :mod:`pcapkit` does not follow,
       as entries read from octet 4 are each misread
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``RIP``, which knows no such
       header and reads its entries from octet 4 (:file:`scapy/layers/rip.py`),
       for the same reason
   * - RIP, the body of a command none of :rfc:`1058`, :rfc:`1582`,
       :rfc:`2091` and :rfc:`2453` gives a format, :meth:`RIPv1.read
       <pcapkit.protocols.application.ripv1.protocol.RIPv1.read>`
     - unset
     - it is kept as the payload, as :rfc:`1058#section-3.1` has traceon,
       traceoff and command 5, Sun's, ignored, and IANA lists command 0 as
       invalid and 12 to 254 as unassigned
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_rip``, which reads it as entries
       (:file:`dissectors/packet-rip.c`), which :mod:`pcapkit` does not follow,
       as no RFC lays it out so; the mimic warns as the ``_wireshark_flags`` rows have it
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``RIP``, which reads it as
       ``RIPEntry`` entries (:file:`scapy/layers/rip.py`), for the same reason
   * - RIP, an update header whose Version is not 1,
       :meth:`RIP._check_update_version
       <pcapkit.protocols.application.rip.protocol.RIP._check_update_version>`
     - unset
     - it is refused, and UDP keeps the datagram as ``Raw``, as :rfc:`2091`
       Section 5.1 has the message silently discarded, and another Version may
       lay the header out otherwise, which makes it structural rather than a
       value rule, as the Flush of the site below is (:issue:`3234`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_rip``, which knows no update header,
       as the row above has it, for the reason it has
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``RIP``, which knows no update
       header, as the row above has it, for the reason it has
   * - RIP, an Update Request whose must-be-zero octets are not zero, or an
       update header whose Flush is neither 0 nor 1, :meth:`RIP._read_extension
       <pcapkit.protocols.application.rip.protocol.RIP._read_extension>`
     - unset
     - it warns on a parse and is refused on a construction (:rfc:`2091`
       Section 5.1). That section words the discard of such a Flush as it does
       that of another Version, but the header's layout is known, so it is a
       value rule, where the Version of the site above is structural
       (:issue:`3234`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rip`` knows no update header
       (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RIP`` knows no update
       header (:file:`scapy/layers/rip.py`)
   * - RIP, more than 25 entries, or 24 with an authentication entry,
       :meth:`RIP._check_entries
       <pcapkit.protocols.application.rip.protocol.RIP._check_entries>`
     - unset
     - it warns on a parse and is refused on a construction
       (:rfc:`1058#section-3.1`, :rfc:`2453#section-4.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rip`` reads every entry the
       message holds (:file:`dissectors/packet-rip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RIP`` reads every entry
       the message holds (:file:`scapy/layers/rip.py`)
   * - RIP, an entry of the family ``0xFFFF`` that does not authenticate the
       message, any of RIPv1's and one past RIPv2's first,
       :meth:`RIPv2.read
       <pcapkit.protocols.application.ripv2.protocol.RIPv2.read>`
     - unset
     - it is read as an entry of a family the receiver does not know, kept as
       ``OtherEntry``, as :rfc:`2453#section-4.1` has the first entry alone
       authenticate a RIPv2 message, and a RIP-1 system ignore it
       (:rfc:`2453#section-5.2`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_rip``, which reads a first entry of
       ``0xFFFF`` as authentication whatever the Version
       (:file:`dissectors/packet-rip.c`), which :mod:`pcapkit` does not follow,
       as authentication is RIPv2's; it flags one past the first as the next
       row has it
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``RIP``, which reads every entry
       of ``0xFFFF`` as a ``RIPAuth``, wherever it is and whatever the Version
       (:file:`scapy/layers/rip.py`), for the same reason
   * - RIP, an entry of a family Wireshark flags, :func:`_wireshark_flags
       <pcapkit.protocols.application.rip.mimic._wireshark_flags>`
     - unset
     - it is read silently, kept as its Address Family Identifier and the 18
       octets after it, as :rfc:`1058#section-3.1` has an entry of a family the
       receiver does not know skipped
   * -
     - ``wireshark``
     - it is read and built, and warned of on a parse, a rebuild and a
       construction, as ``dissect_rip`` flags an entry of a family other than 0
       and 2 as ``Unknown address family``, but one of ``0xFFFF`` as the first
       entry, or as the last, 20 octets, after a first of type 3
       (:file:`dissectors/packet-rip.c`, :issue:`3354`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0's ``RIPEntry`` reads an entry of any family
       silently, laid out as an IP entry's (:file:`scapy/layers/rip.py`), which
       :mod:`pcapkit` does not follow, as no RFC lays another family's out so
   * - RIP, a message Wireshark marks malformed, :func:`_wireshark_flags
       <pcapkit.protocols.application.rip.mimic._wireshark_flags>`
     - unset
     - it is read as the rows above have it, and nothing more is warned of
   * -
     - ``wireshark``
     - as unset, and warned of on a parse, a rebuild and a construction. As
       measured on tshark 5.0.1, ``dissect_rip`` reads an entry every 20 octets
       from octet 4 while more octets than the trailer's are left: a route's
       metric first, and an authentication entry's type, then, of type 2, its
       password, and, of type 3, its fields and the first 16 octets of the
       trailer's Authentication Data, whatever its Auth Data Len. It marks the
       message malformed where a read runs past it, as it does nearly every
       message with a header of :rfc:`1582` or :rfc:`2091`; one past the octets
       captured alone is a capture cut, unflagged, and the data of a message
       parsed on its own is the message (:file:`dissectors/packet-rip.c`,
       :issue:`3354`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``UDP`` dispatches no port to its ``RIP``
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0's ``RIP`` reads such a message silently
       (:file:`scapy/layers/rip.py`)

Auxiliary Data
--------------

.. autodata:: pcapkit.protocols.application.rip.protocol._MEMBERS
   :no-value:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.rip.schema

The headers :rfc:`1582` and :rfc:`2091` add to RIPv1 and RIPv2.

.. autoclass:: pcapkit.protocols.application.rip.schema.Trigger
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rip.schema.UpdateRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rip.schema.Update
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.rip.schema.rip_route

.. autofunction:: pcapkit.protocols.application.rip.schema.rip_entries_length

Data Models
-----------

.. module:: pcapkit.protocols.application.rip.data

.. autoclass:: pcapkit.protocols.application.rip.data.Trigger
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rip.data.UpdateRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rip.data.Update
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.rip.const

.. autodata:: pcapkit.protocols.application.rip.const.RIP_LATER_VERSIONS

.. autodata:: pcapkit.protocols.application.rip.const.RIP_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.rip.const.RIP_EXTENSION_LENGTH

.. autodata:: pcapkit.protocols.application.rip.const.RIP_ENTRY_LENGTH

.. autodata:: pcapkit.protocols.application.rip.const.RIP_MAX_ENTRIES

.. autodata:: pcapkit.protocols.application.rip.const.RIP_INFINITY

.. autodata:: pcapkit.protocols.application.rip.const.RIP_AUTHENTICATION

.. autodata:: pcapkit.protocols.application.rip.const.RIP_IP_FAMILIES
   :no-value:

.. autodata:: pcapkit.protocols.application.rip.const.RIP_ENTRY_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.rip.const.RIP_RESPONSE_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.rip.const.RIP_TRIGGER_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.rip.const.RIP_TRIGGERED_REQUEST

.. autodata:: pcapkit.protocols.application.rip.const.RIP_UPDATE_REQUEST

.. autodata:: pcapkit.protocols.application.rip.const.RIP_UPDATE_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.rip.const.RIP_HEADER_ONLY_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.rip.const.RIP_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.rip.const.RIP_UPDATE_VERSION

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.rip.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.rip.mimic.MIMIC_RULES
   :no-value:

.. autofunction:: pcapkit.protocols.application.rip.mimic._wireshark_flags
.. autofunction:: pcapkit.protocols.application.rip.mimic._wireshark_throws

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Routing_Information_Protocol
.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-2
