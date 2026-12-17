RSVP - Resource ReSerVation Protocol
====================================

.. module:: pcapkit.protocols.application.rsvp
.. module:: pcapkit.protocols.application.rsvp.protocol

:mod:`pcapkit.protocols.application.rsvp.protocol` contains
:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP`, which implements
the extractor for the Resource ReSerVation Protocol (RSVP) [*]_ message of
:rfc:`2205`, whose common header is:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``rsvp.version``           Version
   ------ ----- -------------------------- ------------------------------------
   0          4 ``rsvp.flags``             Flags
   ------ ----- -------------------------- ------------------------------------
   1          8 ``rsvp.type``              Message Type
   ------ ----- -------------------------- ------------------------------------
   2         16 ``rsvp.checksum``          Checksum
   ------ ----- -------------------------- ------------------------------------
   4         32 ``rsvp.ttl``               Send_TTL
   ------ ----- -------------------------- ------------------------------------
   5         40 ``rsvp.reserved``          Reserved
   ------ ----- -------------------------- ------------------------------------
   6         48 ``rsvp.length``            RSVP Length
   ------ ----- -------------------------- ------------------------------------
   8         64 ``rsvp.body``              Objects
   ====== ===== ========================== ====================================

IP protocol 46 carries it. A capture cut inside the header is refused, the
datagram kept as ``Raw``; past it, the body is read to the cut, which the short
read records. The body is read by its Message Type (:rfc:`2205#section-3.1`),
and each object by its Class-Num and C-Type (:rfc:`2205#appendix-A`), a C-Type
as the member of its class's registry in :mod:`pcapkit.const.rsvp`:

.. mermaid::

   flowchart TD
       T{"__message__ has<br/>the Message Type?"}
       T -->|no| R["the body kept as octets"]
       T -->|"yes: another format registered<br/>with register_message"| B["the body decoded"]
       T -->|"yes: Path, Resv, PathErr,<br/>ResvErr, PathTear,<br/>ResvTear and ResvConf"| O
       O["each object to the RSVP Length:<br/>a Length, a Class-Num,<br/>a C-Type and the contents"] --> C
       C{"__object__ has the Class-Num,<br/>and its C-Type a format?"}
       C -->|"yes: SESSION and RSVP_HOP<br/>of C-Type 1 or 2, and<br/>TIME_VALUES of C-Type 1"| D["the contents decoded"]
       C -->|"yes: another format registered<br/>with register_object"| D
       C -->|no| K["the contents kept as octets"]

       click T "rsvp.html#pcapkit.protocols.application.rsvp.protocol.RSVP.__message__"
       click C "rsvp.html#pcapkit.protocols.application.rsvp.protocol.RSVP.__object__"

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.rsvp.protocol.RSVP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __message__
      :no-value:
   .. autoattribute:: __object__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_message
   .. automethod:: register_object
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _lookup_rsvp
   .. automethod:: _read_msg_unknown
   .. automethod:: _read_msg_objects
   .. automethod:: _read_obj_unknown
   .. automethod:: _read_obj_session
   .. automethod:: _read_obj_hop
   .. automethod:: _read_obj_time_values
   .. automethod:: _make_msg_unknown
   .. automethod:: _make_msg_objects
   .. automethod:: _make_obj_unknown
   .. automethod:: _make_obj_session
   .. automethod:: _make_obj_hop
   .. automethod:: _make_obj_time_values
   .. automethod:: _mimic
   .. automethod:: _mimic_rsvp_contents
   .. automethod:: _read_rsvp_object
   .. automethod:: _make_rsvp_object
   .. automethod:: _read_rsvp_c_type
   .. automethod:: _rsvp_size
   .. automethod:: _read_rsvp_address
   .. automethod:: _make_rsvp_address
   .. automethod:: _check_rsvp_c_type
   .. automethod:: _rsvp_name

Header Schemas
--------------

.. module:: pcapkit.protocols.application.rsvp.schema

.. autoclass:: pcapkit.protocols.application.rsvp.schema.RSVP
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.rsvp.schema.rsvp_body_length

Data Models
-----------

.. module:: pcapkit.protocols.application.rsvp.data

.. autoclass:: pcapkit.protocols.application.rsvp.data.RSVP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Object
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.ObjectContents
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Session
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Hop
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.TimeValues
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.rsvp.const

.. autodata:: pcapkit.protocols.application.rsvp.const.RSVP_VERSION
.. autodata:: pcapkit.protocols.application.rsvp.const.RSVP_HEADER_LENGTH
.. autodata:: pcapkit.protocols.application.rsvp.const.RSVP_OBJECT_HEADER_LENGTH

.. _mimic-mode-rsvp:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. Wireshark's dissector reads
RSVP at IP protocols 46 and 134 and at UDP port 3455 (``proto_reg_handoff_rsvp``,
:file:`dissectors/packet-rsvp.c`); Scapy 2.8.0's ``RSVP``, once
``load_contrib('rsvp')`` loads it, at IPv4 protocol 46 alone
(:file:`scapy/contrib/rsvp.py`); and DPKT reads no RSVP: ``IP.unpack`` and
``IP6.unpack`` keep the payload of protocol 46 as octets, as ``__load_protos``
finds no module for its ``IP_PROTO_RSVP`` (:file:`dpkt/ip.py`,
:file:`dpkt/ip6.py`). :mod:`pcapkit` reads RSVP at IP protocol 46 alone.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - RSVP, a Vers other than 1, :meth:`RSVP.read
       <pcapkit.protocols.application.rsvp.protocol.RSVP.read>`
     - unset
     - it is refused, as :rfc:`2205#section-3.1.1` gives version 1 alone a
       layout, and the datagram is kept as ``Raw``
   * -
     - ``wireshark``
     - it is read and built silently as version 1, as
       ``dissect_rsvp_msg_tree`` checks no version
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently as version 1, as Scapy 2.8.0's ``RSVP``
       checks no ``Version`` (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an RSVP Length below 8, :meth:`RSVP.read
       <pcapkit.protocols.application.rsvp.protocol.RSVP.read>`
     - unset
     - it is refused, as the message would end inside its own header
       (:rfc:`2205#section-3.1.1`)
   * -
     - ``wireshark``
     - it is read and built silently as the header alone, as
       ``dissect_rsvp_msg_tree`` reads objects only while their offset is
       below the RSVP Length (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``RSVP``, which reads objects to
       the end of the datagram whatever its ``Length``: the RSVP Length is what
       ends a message (:rfc:`2205#section-3.1.1`), and :mod:`pcapkit` reads
       every message by it (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a message shorter on the wire than its RSVP Length,
       :meth:`RSVP.read
       <pcapkit.protocols.application.rsvp.protocol.RSVP.read>`
     - unset
     - it is refused, as the objects the RSVP Length gives were not all on
       the wire, and the datagram is kept as ``Raw``; a capture cut inside
       the body, which leaves the datagram on the wire as long as the RSVP
       Length, is read as captured, the body ending at the cut, as is a
       message parsed on its own, whose data ends at a cut
   * -
     - ``wireshark``
     - as unset, as ``dissect_rsvp_msg_tree`` reads the objects to the RSVP
       Length and throws past the octets on the wire, reporting the packet
       malformed, and at a capture cut stops at the cut, verifying no
       checksum (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``RSVP``, which reads the
       objects there are, for the reason it departs at a Length below 8; at a
       capture cut it reads them to the cut, as :mod:`pcapkit` does
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an object Length below 4 or past the RSVP Length,
       :meth:`RSVP._read_msg_objects
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_msg_objects>`
     - unset
     - it is refused, as the objects after it have no offset to be read at
       (:rfc:`2205#section-3.1.2`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_rsvp_msg_tree`` flags a Length below 4 with
       ``ei_rsvp_invalid_length`` and reads no object past it; one past the
       RSVP Length is read on, out of the octets after the message, which
       :mod:`pcapkit` does not follow, as those are the next layer's
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0's ``RSVP_Object``, which reads the
       fields of a class it has a layer for whatever the Length, and the octets
       after them as the next object: an object's Length is what ends it
       (:rfc:`2205#section-3.1.2`) (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a capture cut inside an object,
       :meth:`RSVP._read_msg_objects
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_msg_objects>`
     - unset
     - the objects before it are read, the one it ends inside keeps the
       contents captured as raw octets, its Length checked as a whole
       object's is, and one it ends inside the header of is kept as the octets
       captured, so that the message rebuilds as captured
   * -
     - ``wireshark``
     - as unset, but the one it ends inside, where its contents are not of
       the size their C-Type gives, is read silently where the capture holds
       each field Wireshark reads of them, as at a cut past a long object's
       fields, refused where the field Wireshark throws at runs past the
       octets on the wire, ending the frame "Malformed Packet", and warned of
       as unset where that field ends on the wire, as the row below for such
       contents has it. Wireshark ends the frame "Packet size limited during
       capture" at a cut where the field it throws at ends on the wire, with
       no RSVP tree where ``summary_session`` or ``summary_template`` reads
       that field: ``dissect_rsvp_common`` builds the Info column with them,
       from the SESSION, SENDER_TEMPLATE or FILTER_SPEC
       ``find_rsvp_session_tempfilt`` finds by a Class-Num the capture holds,
       before it calls ``dissect_rsvp_msg_tree``, which reads the message
       field by field. A capture cut stays a short read, as on its own the end
       of the data is a cut (:issue:`2880`) (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0's ``RSVP_Object`` reads the objects to the
       cut, keeping the contents captured of the one it ends inside as octets,
       and a header it ends inside as ``Raw`` (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an object Length not a multiple of 4,
       :meth:`RSVP._read_rsvp_object
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_rsvp_object>`
     - unset
     - it is read on by its Length and warned of, and refused on construction
       (:rfc:`2205#section-3.1.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_msg_tree`` checks only
       that it is at least 4 (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` checks
       no ``Length`` (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, contents not of the size their C-Type gives,
       :meth:`RSVP._read_rsvp_object
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_rsvp_object>`
     - unset
     - they are kept as raw octets and warned of, and refused on construction
       (:rfc:`2205#appendix-A`)
   * -
     - ``wireshark``
     - they are kept as raw octets silently, departing from
       ``dissect_rsvp_session``, ``dissect_rsvp_hop`` and
       ``dissect_rsvp_time_values``, which read each field at its offset
       whatever the Length: a short object's fields would come out of the
       octets after it, the next object's or, past the RSVP Length, the next
       layer's, and a long one's extra octets would be dropped. Those throw at
       the first field the capture does not hold, an IPv4 SESSION's Port
       first, as tshark 5.0.1's ``summary_session`` reads it ahead of the
       rest. Where that field runs past the octets on the wire too, ending the
       frame "Malformed Packet", they are refused (:issue:`3296`); where it
       ends on the wire, ending the frame "Packet size limited during
       capture", they are as unset, as a capture cut stays a short read
       (:issue:`2880`) (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - they are kept as raw octets silently, departing from Scapy 2.8.0's
       ``RSVP_HOP`` and ``RSVP_Time``, which read their fields whatever the
       Length, for the reason Wireshark's are departed from
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, contents a format registered with :meth:`RSVP.register_object
       <pcapkit.protocols.application.rsvp.protocol.RSVP.register_object>`
       refuses, :meth:`RSVP._read_rsvp_object
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_rsvp_object>`
     - unset
     - they are kept as raw octets and warned of, and refused on construction
   * -
     - ``wireshark``
     - they are kept as raw octets silently, as Wireshark has no such format
       to refuse them by
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - they are kept as raw octets silently, as Scapy 2.8.0 has no such
       format to refuse them by
   * - RSVP, a SESSION whose DestAddress or Protocol Id is zero,
       :meth:`RSVP._read_obj_session
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_session>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2205#appendix-A.1` has each be non-zero
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_session`` checks
       neither (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` hands a
       SESSION of C-Type 1 or 2 to no layer, keeping it as ``Raw``
       (:file:`scapy/contrib/rsvp.py`)

.. [*] https://en.wikipedia.org/wiki/Resource_Reservation_Protocol
