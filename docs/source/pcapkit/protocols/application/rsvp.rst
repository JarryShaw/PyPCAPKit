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
and the contents of each object by its Class-Num (:rfc:`2205#section-3.1.2`), a
C-Type as the member of its class's registry in :mod:`pcapkit.const.rsvp`:

.. mermaid::

   flowchart TD
       T{"__message__ has<br/>the Message Type?"}
       T -->|no| R["the body kept as octets"]
       T -->|"yes: another format registered<br/>with register_message"| B["the body decoded"]
       T -->|"yes: Path, Resv, PathErr,<br/>ResvErr, PathTear,<br/>ResvTear and ResvConf"| O
       O["each object to the RSVP Length:<br/>a Length, a Class-Num,<br/>a C-Type and the contents"] --> C
       C{"__object__ has<br/>the Class-Num?"}
       C -->|"yes: a format registered<br/>with register_object"| D["the contents decoded"]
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
   .. automethod:: _make_msg_unknown
   .. automethod:: _make_msg_objects
   .. automethod:: _mimic
   .. automethod:: _read_rsvp_object
   .. automethod:: _make_rsvp_object
   .. automethod:: _read_rsvp_c_type
   .. automethod:: _rsvp_name
   .. automethod:: _read_obj_unknown
   .. automethod:: _make_obj_unknown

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
       contents captured as raw octets, and one it ends inside the header of
       is kept as the octets captured, so that the message rebuilds as
       captured
   * -
     - ``wireshark``
     - as unset, though Wireshark ends the frame "Packet size limited during
       capture" with no RSVP tree where the cut is inside a SESSION,
       SENDER_TEMPLATE or FILTER_SPEC whose Class-Num the capture holds:
       ``dissect_rsvp_common`` builds the Info column, by calling
       ``find_rsvp_session_tempfilt``, which finds such an object, and
       ``summary_session`` or ``summary_template``, which throw at a cut
       ahead of a field they summarize, before it calls
       ``dissect_rsvp_msg_tree``. At any other cut, ``dissect_rsvp_msg_tree``
       reads the message field by field, to the first field past it. A
       capture cut stays a short read, as on its own the end of the data is
       a cut (:issue:`2880`) (:file:`dissectors/packet-rsvp.c`)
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

.. [*] https://en.wikipedia.org/wiki/Resource_Reservation_Protocol
