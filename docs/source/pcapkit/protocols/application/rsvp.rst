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
       accTitle: RSVP Body Decoding
       accDescr {
           Flowchart: where __message__ lacks the Message Type, the body is kept as
           octets, and where it holds another format registered with register_message,
           the body is decoded. Path, Resv, PathErr, ResvErr, PathTear, ResvTear,
           ResvConf, Hello, Integrity Challenge and Integrity Response read each object
           to the RSVP Length, as a Length, a Class-Num, a C-Type and the contents,
           which are decoded where __object__ has the Class-Num and its C-Type a format,
           as SESSION, RSVP_HOP, ERROR_SPEC, SCOPE, RESV_CONFIRM and HELLO of C-Type 1
           or 2, INTEGRITY, TIME_VALUES, STYLE, RSVP_LABEL, EXPLICIT_ROUTE, RECORD_ROUTE,
           CHALLENGE and POLICY_DATA of C-Type 1, FLOWSPEC, SENDER_TSPEC and ADSPEC of
           C-Type 2, SESSION_ATTRIBUTE of C-Type 1 or 7, FILTER_SPEC, SENDER_TEMPLATE and
           LABEL_REQUEST of C-Type 1, 2 or 3, or another format registered with
           register_object, and kept as octets otherwise.
       }

       T{"__message__ has<br/>the Message Type?"}
       T -->|no| R["the body kept as octets"]
       T -->|"yes: another format registered<br/>with register_message"| B["the body decoded"]
       T -->|"yes: Path, Resv, PathErr,<br/>ResvErr, PathTear, ResvTear,<br/>ResvConf, Hello,<br/>Integrity Challenge and<br/>Integrity Response"| O
       O["each object to the RSVP Length:<br/>a Length, a Class-Num,<br/>a C-Type and the contents"] --> C
       C{"__object__ has the Class-Num,<br/>and its C-Type a format?"}
       C -->|"yes: SESSION, RSVP_HOP,<br/>ERROR_SPEC, SCOPE,<br/>RESV_CONFIRM and HELLO<br/>of C-Type 1 or 2, INTEGRITY,<br/>TIME_VALUES, STYLE, RSVP_LABEL,<br/>EXPLICIT_ROUTE, RECORD_ROUTE,<br/>CHALLENGE and POLICY_DATA<br/>of C-Type 1,<br/>FLOWSPEC, SENDER_TSPEC<br/>and ADSPEC of C-Type 2, SESSION_ATTRIBUTE<br/>of C-Type 1 or 7, and FILTER_SPEC,<br/>SENDER_TEMPLATE and<br/>LABEL_REQUEST<br/>of C-Type 1, 2 or 3"| D["the contents decoded"]
       C -->|"yes: another format registered<br/>with register_object"| D
       C -->|no| K["the contents kept as octets"]

       click T "rsvp.html#pcapkit.protocols.application.rsvp.protocol.RSVP.__message__"
       click C "rsvp.html#pcapkit.protocols.application.rsvp.protocol.RSVP.__object__"

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.rsvp.protocol.RSVP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:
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

   .. automethod:: _lookup_rsvp
   .. automethod:: _read_msg_unknown
   .. automethod:: _read_msg_objects
   .. automethod:: _read_obj_unknown
   .. automethod:: _read_obj_session
   .. automethod:: _read_obj_hop
   .. automethod:: _read_obj_integrity
   .. automethod:: _read_obj_time_values
   .. automethod:: _read_obj_error_spec
   .. automethod:: _read_obj_scope
   .. automethod:: _read_obj_style
   .. automethod:: _read_obj_intserv
   .. automethod:: _read_obj_filter_spec
   .. automethod:: _read_obj_policy_data
   .. automethod:: _read_obj_resv_confirm
   .. automethod:: _read_obj_label
   .. automethod:: _read_obj_label_request
   .. automethod:: _read_obj_route
   .. automethod:: _read_obj_hello
   .. automethod:: _read_obj_challenge
   .. automethod:: _read_obj_session_attribute
   .. automethod:: _make_msg_unknown
   .. automethod:: _make_msg_objects
   .. automethod:: _make_obj_unknown
   .. automethod:: _make_obj_session
   .. automethod:: _make_obj_hop
   .. automethod:: _make_obj_integrity
   .. automethod:: _make_obj_time_values
   .. automethod:: _make_obj_error_spec
   .. automethod:: _make_obj_scope
   .. automethod:: _make_obj_style
   .. automethod:: _make_obj_intserv
   .. automethod:: _make_obj_filter_spec
   .. automethod:: _make_obj_policy_data
   .. automethod:: _make_obj_resv_confirm
   .. automethod:: _make_obj_label
   .. automethod:: _make_obj_label_request
   .. automethod:: _make_obj_route
   .. automethod:: _make_obj_hello
   .. automethod:: _make_obj_challenge
   .. automethod:: _make_obj_session_attribute
   .. automethod:: _read_rsvp_object
   .. automethod:: _make_rsvp_object
   .. automethod:: _read_rsvp_subobject
   .. automethod:: _make_rsvp_subobject
   .. automethod:: _read_intserv_parameter
   .. automethod:: _make_intserv_fragment
   .. automethod:: _make_intserv_parameter
   .. automethod:: _make_rsvp_items
   .. automethod:: _make_intserv_length
   .. automethod:: _intserv_formatted
   .. automethod:: _read_intserv_float
   .. automethod:: _make_intserv_float
   .. automethod:: _read_rsvp_c_type
   .. automethod:: _rsvp_fits
   .. automethod:: _read_rsvp_address
   .. automethod:: _make_rsvp_address
   .. automethod:: _check_rsvp_c_type
   .. automethod:: _rsvp_name
   .. automethod:: _make_data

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

.. autoclass:: pcapkit.protocols.application.rsvp.data.Subobject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.IntServParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Session
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Hop
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Integrity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.TimeValues
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.ErrorSpec
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.SubCodeErrorSpec
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Scope
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Style
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.FilterSpec
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.FlowLabelFilterSpec
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.PolicyData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.PolicyElement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.ResvConfirm
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Label
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.LabelRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.ATMLabelRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.FrameRelayLabelRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Route
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.ExplicitSubobject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.IPPrefixSubobject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.ASSubobject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.RecordSubobject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.IPAddressSubobject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.LabelSubobject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Hello
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.Challenge
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.SessionAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.RASessionAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.IntServ
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.IntServFragment
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.RawParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.TokenBucketTSpec
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.GuaranteedRSpec
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.IntegerParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.rsvp.data.FloatParameter
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.rsvp.const

.. autodata:: pcapkit.protocols.application.rsvp.const.RSVP_VERSION
.. autodata:: pcapkit.protocols.application.rsvp.const.RSVP_HEADER_LENGTH
.. autodata:: pcapkit.protocols.application.rsvp.const.RSVP_OBJECT_HEADER_LENGTH
.. autodata:: pcapkit.protocols.application.rsvp.const.RSVP_MAX_PRIORITY
.. autodata:: pcapkit.protocols.application.rsvp.const.RSVP_INTSERV_VERSION

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.rsvp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.rsvp.mimic.MIMIC_RULES
   :no-value:

.. autofunction:: pcapkit.protocols.application.rsvp.mimic._mimic_rsvp_contents
.. autofunction:: pcapkit.protocols.application.rsvp.mimic._mimic_intserv_reads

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

Wireshark reads each field of the contents :mod:`pcapkit` decodes at its
offset whatever the Length, a short object's out of the octets after it, and
throws at the first the capture does not hold, which tshark 5.0.1 calls
"Malformed Packet" where that field runs past the octets on the wire, and
"Packet size limited during capture" where it ends on them. The exceptions
are a FILTER_SPEC or SENDER_TEMPLATE of C-Type 3, which
``dissect_rsvp_template_filter`` reads as data, to the Length, so that it
throws only at a capture cut inside it, on the wire, as does a CHALLENGE, which
``dissect_rsvp_unknown`` reads so, as Wireshark has no CHALLENGE format, and a
POLICY_DATA, whose contents ``dissect_rsvp_policy`` reads so; an
INTEGRITY's Keyed Message Digest, which ``dissect_rsvp_integrity`` reads by the
Length less 20, so that a Length below 19 throws as past the octets on the
wire, and one of 19 reads to the end of those captured; an ERROR_SPEC of no
contents, of which ``dissect_rsvp_error`` reads no field; and a SCOPE, whose
addresses ``dissect_rsvp_scope`` reads while the Length leaves octets, each
whole, so that it reads none of one of no address. An IPv4 SESSION's Port, and
an IPv4 FILTER_SPEC's or SENDER_TEMPLATE's SrcPort, is read first, as
``summary_session`` and ``summary_template`` read it ahead of the rest. They
build the Info column in ``dissect_rsvp_common``, from the SESSION,
SENDER_TEMPLATE or FILTER_SPEC ``find_rsvp_session_tempfilt`` finds by a
Class-Num the capture holds, before ``dissect_rsvp_msg_tree`` reads the
message, so a throw there leaves no RSVP tree
(:file:`dissectors/packet-rsvp.c`).

Wireshark decodes contents :mod:`pcapkit` keeps as raw octets the same way,
as a SESSION of C-Type 7 by the layout of :rfc:`3209#section-4.6.1.1`, a
SENDER_TEMPLATE or FILTER_SPEC of C-Type 7 by those of
:rfc:`3209#section-4.6.2.1` and :rfc:`3209#section-4.6.3.1`, an
RSVP_LABEL of C-Type 2 by that of :rfc:`3473#section-2.3`, a LABEL_REQUEST of
C-Type 4 or 5 by that of :rfc:`3473#section-2.1`, an RSVP_HOP
of C-Type 3 or 4 by that of :rfc:`3473#section-8.1.1`, an ERROR_SPEC of
C-Type 3 or 4 by that of :rfc:`3473#section-8.2.1`, a FLOWSPEC or
SENDER_TSPEC of C-Type 4, 5, 6 or 8 by those of :rfc:`4606`, :rfc:`4328`,
:rfc:`6003` and :rfc:`7792`. Each value
reads such contents silently, as unset does, short or not: the mimic covers
the sites where an engine departs from an RFC :mod:`pcapkit` honours
(:issue:`3214`), and :mod:`pcapkit` honours none of those layouts, reading no field
of such contents.

Scapy 2.8.0's ``RSVP_Object.guess_payload_class`` returns no class for a SESSION
of C-Type 1, so Scapy reads every object after one as ``Raw``; the Scapy cells
were measured with each row's object after an RSVP_HOP.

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
   * - RSVP, an Integrity Challenge or Integrity Response message,
       :meth:`RSVP._read_msg_objects
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_msg_objects>`
     - unset
     - its objects are read as a Path message's are, as
       :rfc:`2747#section-4.3` lays the two out, under the Message Types 25
       and 26 :rfc:`3097#section-2` gives them
   * -
     - ``wireshark``
     - as unset, as ``dissect_rsvp_msg_tree`` reads the objects of any
       Message Type, flagging none: tshark 5.0.1 names the type
       ``Unknown (25)`` or ``Unknown (26)``, and reads a CHALLENGE as data, as
       ``dissect_rsvp_unknown`` does (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 binds ``RSVP_Object`` after ``RSVP`` whatever
       its ``Class``, handing an INTEGRITY and a CHALLENGE to ``RSVP_Data``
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
       every field Wireshark reads of them, as at a cut past a long object's
       fields, and otherwise as the row for such contents has it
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
   * - RSVP, an RSVP_HOP, INTEGRITY, TIME_VALUES, LABEL_REQUEST, CHALLENGE or
       POLICY_DATA of a C-Type other than 1, or a SENDER_TSPEC or ADSPEC of one
       other than 2, :meth:`RSVP._read_obj_hop
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_hop>`,
       :meth:`RSVP._read_obj_integrity
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_integrity>`,
       :meth:`RSVP._read_obj_time_values
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_time_values>`,
       :meth:`RSVP._read_obj_label_request
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_label_request>`,
       :meth:`RSVP._read_obj_challenge
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_challenge>`,
       :meth:`RSVP._read_obj_policy_data
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_policy_data>`
       and :meth:`RSVP._read_obj_intserv
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_intserv>`
     - unset
     - it is read by the format its Class-Num and C-Type name together
       (:rfc:`2205#section-3.1.2`): an RSVP_HOP of C-Type 2 as an IPv6
       address and LIH (:rfc:`2205#appendix-A.2`), a LABEL_REQUEST of C-Type
       2 or 3 with an ATM or Frame Relay label range
       (:rfc:`3209#section-4.2.2`, :rfc:`3209#section-4.2.3`), and one of
       another C-Type, such as an RSVP_HOP of C-Type 3 or 4 or a LABEL_REQUEST
       of C-Type 4 or 5, or a TIME_VALUES, an INTEGRITY, a CHALLENGE or a
       POLICY_DATA, as raw octets, as :rfc:`2205#appendix-A`,
       :rfc:`3209#section-4.2`, :rfc:`2747` and :rfc:`2750` give their contents
       no format, and a SENDER_TSPEC or ADSPEC of a C-Type other than 2 as raw
       octets, as :rfc:`2210#section-3.1` and :rfc:`2210#section-3.3` give
       C-Type 2 alone the Integrated Services format
   * -
     - ``wireshark``
     - as unset, as ``dissect_rsvp_hop``, ``dissect_rsvp_time_values``,
       ``dissect_rsvp_label_request`` and ``dissect_rsvp_tspec`` read each by
       its C-Type too, an
       RSVP_HOP of C-Type 3 or 4, or a LABEL_REQUEST of C-Type 4 or 5, by a
       layout :mod:`pcapkit` keeps as octets, as the paragraphs above have
       it, and one of another C-Type, or a TIME_VALUES, as data, as
       ``dissect_rsvp_unknown`` reads a CHALLENGE and ``dissect_rsvp_policy`` a
       POLICY_DATA of any C-Type; an ADSPEC or
       INTEGRITY of another C-Type is kept as raw octets too, departing from
       ``dissect_rsvp_adspec`` and ``dissect_rsvp_integrity``, which read one
       of any C-Type by C-Type 2's or C-Type 1's layout, as no RFC gives
       another C-Type that layout (:issue:`3214`); tshark 5.0.1 reads an
       INTEGRITY of C-Type 2 and 4 octets of contents as malformed
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, silently as Scapy 2.8.0 reads it, but by its C-Type,
       departing from Scapy's ``RSVP_Object``, which hands each RSVP_HOP to
       ``RSVP_HOP``, each TIME_VALUES to ``RSVP_Time``, each LABEL_REQUEST
       to ``RSVP_LabelReq`` and each SENDER_TSPEC to ``RSVP_SenderTSPEC``
       whatever the C-Type. Those read an IPv4 address
       and LIH out of the first 8 octets, a refresh period out of the first
       4, a Reserved field and an L3PID out of the first 4, as of C-Type
       1, and an Integrated Services message and service header out of the
       first 8, as of C-Type 2, and the octets after them as the next object
       or a SENDER_TSPEC's data, an IPv6 RSVP_HOP's
       last 12, an IF_ID RSVP_HOP's TLVs and a label range among them: an
       object's C-Type names its format within its class, and its Length
       ends it (:rfc:`2205#section-3.1.2`). An INTEGRITY, a CHALLENGE or a
       POLICY_DATA it hands to ``RSVP_Data``, which reads no field of it
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, contents not of the size their C-Type gives,
       :meth:`RSVP._read_rsvp_object
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_rsvp_object>`
     - unset
     - they are kept as raw octets and warned of, and refused on construction
       (:rfc:`2205#appendix-A`), as is a SCOPE of no address, which is never
       sent (:rfc:`2205#section-3.4`), an EXPLICIT_ROUTE or RECORD_ROUTE of no
       subobject, which is an error (:rfc:`3209#section-4.3.4.1`,
       :rfc:`3209#section-4.4.1`), or of a subobject past it or of a Length
       below 2, which leaves the next none to start at, a
       SESSION_ATTRIBUTE its Name Length runs past, and a FLOWSPEC,
       SENDER_TSPEC or ADSPEC of C-Type 2 below its message header, whose
       overall length is not that of its contents, or with a fragment or parameter
       past the one holding it (:rfc:`2210`, appendix 1), an INTEGRITY
       below the 16 octets ahead of its Keyed Message Digest
       (:rfc:`2747#section-2.1`), and a POLICY_DATA below the 4 octets ahead
       of its Option List, whose Data Offset is below 8 or past the object,
       or with an option below its header or past the Data Offset, or a
       policy element below 4 octets or past the object
       (:rfc:`2750#section-3.1`, :rfc:`2750#section-3.3`)
   * -
     - ``wireshark``
     - they are kept as raw octets silently, departing from
       ``dissect_rsvp_session``, ``dissect_rsvp_hop``,
       ``dissect_rsvp_integrity``,
       ``dissect_rsvp_time_values``, ``dissect_rsvp_error``,
       ``dissect_rsvp_scope``, ``dissect_rsvp_style``,
       ``dissect_rsvp_template_filter``, ``dissect_rsvp_confirm``,
       ``dissect_rsvp_label``, ``dissect_rsvp_label_request``,
       ``dissect_rsvp_hello``, ``dissect_rsvp_flowspec``,
       ``dissect_rsvp_tspec`` and ``dissect_rsvp_adspec``, which read a short
       object's fields out of the
       octets after it, the next
       object's or, past the RSVP Length, the next layer's, and drop a long
       one's extra octets. They are refused where the field Wireshark throws
       at runs past the octets on the wire (:issue:`3296`), and as unset where
       it ends on them, as a capture cut stays a short read (:issue:`2880`),
       as is a FILTER_SPEC or SENDER_TEMPLATE of C-Type 3 that a cut ends
       inside, whose contents ``dissect_rsvp_template_filter`` reads as data,
       to the Length, a CHALLENGE, which ``dissect_rsvp_unknown`` reads so,
       and a POLICY_DATA, which ``dissect_rsvp_policy`` reads so, as tshark
       5.0.1 reads each of those above silently.
       ``dissect_rsvp_integrity`` is followed so for an INTEGRITY, and
       its Keyed Message Digest, which it reads by the Length less 20: one
       whose Length is below 19 is refused where the capture holds the fields
       ahead of the digest, as tshark 5.0.1 reads one of 16 or 4 as malformed
       whatever follows it, and one of 19 is kept silently, as it reads that
       digest to the end of the octets captured. An ERROR_SPEC of no contents
       and a SCOPE of no address are kept so silently whatever the capture
       holds, as ``dissect_rsvp_error`` and ``dissect_rsvp_scope`` read no
       field of them. ``dissect_rsvp_session_attribute`` is followed so for the
       fields ahead of the Session Name and for the name, which it reads by the
       Name Length out of the octets after a short object, a NUL ahead of
       another octet of it flagged and kept as unset keeps it.
       ``dissect_rsvp_ro_subobjects`` is followed so for a route: it reads no
       subobject of an empty one, and reads each subobject's fields at its
       Type's offsets, those of Types 1 to 4, 32, 64 and 65, and the third
       octet of the others, stepping by its Length while inside the
       contents; a Length below 1, which it flags with
       ``ei_rsvp_invalid_length``, is kept as unset keeps it. Its SRLG and
       private-use subobjects, which RFC 3209 gives no format and
       :mod:`pcapkit` keeps as raw octets, so their reads past the third octet
       are not modelled, are taken as the others. ``dissect_rsvp_flowspec``,
       ``dissect_rsvp_tspec`` and ``dissect_rsvp_adspec`` are followed so for
       Integrated Services contents: they read no overall length, but the
       message header, then while the Length leaves octets each fragment's
       header and, to its length, each parameter's header and the fields of
       its number whatever its length, those of 127, 128 and 130 in a
       FLOWSPEC, of 126, 127 and 128 in a SENDER_TSPEC, and of 4, 6, 8, 10
       and 133 to 136 in an ADSPEC, whose octets left ``dissect_rsvp_adspec``
       counts by each parameter's length rather than its fragment's; a
       FLOWSPEC whose Length leaves below 4
       octets for the message header or a fragment header, which
       ``dissect_rsvp_flowspec`` flags with ``ei_rsvp_invalid_length``, is
       kept as unset keeps it (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - they are kept as raw octets silently, departing from Scapy 2.8.0's
       ``RSVP_HOP``, ``RSVP_Time`` and ``RSVP_LabelReq``, which read their
       fields whatever the Length, for the reason Wireshark's are departed
       from, and as Scapy's
       ``RSVP_Data`` keeps an ERROR_SPEC's, a SCOPE's, a STYLE's, a
       FILTER_SPEC's, a SENDER_TEMPLATE's, a RESV_CONFIRM's, an RSVP_LABEL's,
       an EXPLICIT_ROUTE's, a RECORD_ROUTE's, a HELLO's, a FLOWSPEC's, an
       ADSPEC's, an INTEGRITY's, a CHALLENGE's or a POLICY_DATA's by the Length;
       a SENDER_TSPEC's ``RSVP_SenderTSPEC`` reads an Integrated Services message
       and service header as 8 octets, and the rest to the Length as data, and
       a SESSION_ATTRIBUTE's ``RSVP_SessionAttrb`` reads as 3 octets, a 2-octet
       ``Name_length`` and a name of that length, whatever the C-Type, for the
       same reason (:file:`scapy/contrib/rsvp.py`)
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
   * - RSVP, an INTEGRITY's Handshake Flag, :meth:`RSVP._read_obj_integrity
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_integrity>`
     - unset
     - it is read from the top bit of Flags (``0x80``), as
       :rfc:`2747#section-2.1` numbers it bit 0
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_rsvp_integrity``, which reads it
       from the low bit (``0x01``): tshark 5.0.1 shows Flags ``0x80`` as
       "Not capable" and ``0x01`` as "Capable"
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0's ``RSVP_Object`` hands an INTEGRITY to
       ``RSVP_Data``, which reads no field of it
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an INTEGRITY whose Flags set a bit other than the Handshake Flag,
       or whose Reserved octet is not zero, :meth:`RSVP._read_obj_integrity
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_integrity>`
     - unset
     - it is read on and warned of, once for each, and refused on
       construction, as :rfc:`2747#section-4.1` has both be 0
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_integrity`` reads
       neither the Reserved octet nor a Flags bit but its handshake one
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` hands an
       INTEGRITY to ``RSVP_Data``, which reads no field of it
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, the Error Value of an ERROR_SPEC of Error Code 1, 12 or 21,
       :meth:`RSVP._read_obj_error_spec
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_error_spec>`
     - unset
     - its ss, u and r bits are read apart, and its low 12 bits as the
       sub-code, by the code's registry where ss, u and r are all zero, or ss
       alone for code 21, and as an :class:`int` otherwise, as
       :rfc:`2205#appendix-B` lays the value out as ``ssur cccc cccc cccc``,
       or ``ss00 cccc cccc cccc`` for code 21, and lists its sub-codes only there
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_rsvp_error_value``, which for code 1
       or 21 takes ss from the low octet's top two bits (``0xc0``) and looks
       the rest up by all 16 bits, so that a valid organization- or
       service-specific value shows as ``Unknown``: tshark 5.0.1 shows
       ``0x8002`` under code 1 as ``Unknown (32770)``, and ``0x0080`` as an
       organization-specific sub-code. :mod:`pcapkit` reads ss from the top
       two bits, where the RFC lays it; Wireshark shows code 12's as a number
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0's ``RSVP_Object`` hands an ERROR_SPEC to
       ``RSVP_Data``, which reads no field of it (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an ERROR_SPEC Error Value of Error Code 1, 12 or 21 whose ss is
       ``0b01``, or which sets the r bit, or for code 21 the u bit,
       :meth:`RSVP._read_obj_error_spec
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_error_spec>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2205#appendix-B` gives an ss of ``0b01`` no meaning and has the r
       bit be zero, and for code 21 both bits after ss
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_error_value`` flags
       none of them (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` hands an
       ERROR_SPEC to ``RSVP_Data``, which reads no field of it
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a SCOPE address lower than the one before it,
       :meth:`RSVP._read_obj_scope
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_scope>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2205#appendix-A.6` lists the addresses in ascending numerical
       order; a repeated address is in that order, and read silently
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_scope`` checks no
       order (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` hands a
       SCOPE to ``RSVP_Data``, which reads no field of it
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a FILTER_SPEC or SENDER_TEMPLATE whose SrcAddress is zero,
       :meth:`RSVP._read_obj_filter_spec
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_filter_spec>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2205#appendix-A.9` has it be non-zero
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_template_filter``
       checks no SrcAddress (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` hands a
       FILTER_SPEC or SENDER_TEMPLATE to ``RSVP_Data``, which reads no field
       of it (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a POLICY_DATA whose Reserved field is not zero, or with an option
       other than a FILTER_SPEC, a SCOPE, an RSVP_HOP, an INTEGRITY or a
       TIME_VALUES, :meth:`RSVP._read_obj_policy_data
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_policy_data>`
     - unset
     - it is read on and warned of, once for each, and refused on
       construction, as :rfc:`2750#section-3.1` has the Reserved field be 0,
       and :rfc:`2750#section-3.2` describes the set of options that may
       appear in a POLICY_DATA; a POLICY_DATA option's contents are kept as
       raw octets, as they would hold options in turn
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_policy`` reads the
       contents as data, flagging none (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` hands a
       POLICY_DATA to ``RSVP_Data``, which reads no field of it
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a POLICY_DATA whose options hold both a FILTER_SPEC and a SCOPE,
       :meth:`RSVP._read_obj_policy_data
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_policy_data>`
     - unset
     - it is read on and warned of, once, and refused on construction, as
       :rfc:`2750#section-3.2` has the two be mutually exclusive, not to be
       mixed
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_policy`` reads the
       contents as data, flagging none (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` hands a
       POLICY_DATA to ``RSVP_Data``, which reads no field of it
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an option of a POLICY_DATA, :meth:`RSVP._read_obj_policy_data
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_policy_data>`
     - unset
     - it is read as any object is, the rows above applying to it, as
       :rfc:`2750#section-3.2` has every option be an RSVP object
   * -
     - ``wireshark``
     - it is read as any object is under ``wireshark``, the rows above
       applying to it, departing from ``dissect_rsvp_policy``, which reads
       the Option List as data, as :rfc:`2750#section-3.2` has every option be
       an RSVP object, and :mod:`pcapkit` reads it as one; one those rows
       refuse leaves the POLICY_DATA's contents as raw octets, silently
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Data`` reads no
       field of a POLICY_DATA (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a LABEL_REQUEST of a Frame Relay label range whose DLI is
       neither 0 nor 2, or is 0 under a DLCI setting a bit past the 10 it
       gives, :meth:`RSVP._read_obj_label_request
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_label_request>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`3209#section-4.2.3` supports a DLI of 0, of 10-bit DLCIs, and
       of 2, of 23-bit ones, each right justified, its unused bits set to 0
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_label_request``
       flags neither, showing such a DLI as "INVALID" with both DLCIs as 0,
       and such a DLCI masked to its 10 bits, in its tree alone
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_LabelReq``
       reads no label range (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an EXPLICIT_ROUTE or RECORD_ROUTE subobject whose Length is below
       4, not a multiple of 4, or not its Type's,
       :meth:`RSVP._read_rsvp_subobject
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_rsvp_subobject>`
     - unset
     - it is kept as raw octets and warned of, and refused on construction, as
       :rfc:`3209#section-4.3.3` and :rfc:`3209#section-4.4.1` have each Length
       be a multiple of 4 and at least 4, and give each Type its Length
   * -
     - ``wireshark``
     - it is kept as raw octets silently where Wireshark reads the route
       silently, as ``dissect_rsvp_ro_subobjects`` flags only a Length below
       1, reading a Type's fields at their offsets whatever the Length, out of
       the octets after a short subobject; it is refused where those run past
       the message, at which Wireshark throws, and kept as unset keeps it
       where they run past the capture or the route holds a Length below 1,
       as the size row says (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is kept as raw octets silently, as Scapy 2.8.0's ``RSVP_Object``
       hands an EXPLICIT_ROUTE or RECORD_ROUTE to ``RSVP_Data``, which reads no
       field of it (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a HELLO whose Src_Instance is zero, :meth:`RSVP._read_obj_hello
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_hello>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`3209#section-5.2` has it never be zero
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_hello`` checks no
       Src_Instance (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` hands a
       HELLO to ``RSVP_Data``, which reads no field of it
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a CHALLENGE whose Reserved field is not zero,
       :meth:`RSVP._read_obj_challenge
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_challenge>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2747#section-4.3` lays the field out as 0
   * -
     - ``wireshark``
     - it is read and built silently, as Wireshark has no CHALLENGE format,
       and ``dissect_rsvp_unknown`` reads its contents as data
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Object`` hands a
       CHALLENGE to ``RSVP_Data``, which reads no field of it
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a SESSION_ATTRIBUTE Setup or Holding Priority past 7,
       :meth:`RSVP._read_obj_session_attribute
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_session_attribute>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`3209#section-4.7.1` gives each the range of 0 to 7
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_session_attribute``
       checks neither (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_SessionAttrb``
       checks neither (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a SESSION_ATTRIBUTE Session Name padded with octets other than
       NULL, :meth:`RSVP._read_obj_session_attribute
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_session_attribute>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`3209#section-4.7.1` has the Session Name null padded
       (:issue:`3945`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_session_attribute``
       reads no padding (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_SessionAttrb``
       reads no padding (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a SESSION_ATTRIBUTE Session Name holding a NUL ahead of another
       octet, :meth:`RSVP._read_obj_session_attribute
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_session_attribute>`
     - unset
     - it is read and built silently, as :rfc:`3209#section-4.7.1` gives the
       name's octets no rule
   * -
     - ``wireshark``
     - it is read on and warned of on a parse, a rebuild and a construction,
       and built, as ``dissect_rsvp_session_attribute`` reads the name as a
       string, which Wireshark flags with ``Trailing stray characters``
       (:issue:`3316`, :file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_SessionAttrb``
       reads the name as octets (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, Integrated Services contents of a message format version other
       than 0, :meth:`RSVP._read_obj_intserv
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_intserv>`
     - unset
     - they are kept as raw octets silently, as :rfc:`2210` (appendix 1)
       gives version 0 alone a layout, a version naming the format
       (:issue:`3234`)
   * -
     - ``wireshark``
     - they are read and built silently by version 0's layout, as
       ``dissect_rsvp_flowspec``, ``dissect_rsvp_tspec`` and
       ``dissect_rsvp_adspec`` check no version, as the common header's Vers is followed
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 decodes no Integrated Services parameter of
       any version: ``RSVP_SenderTSPEC`` reads a SENDER_TSPEC's message and
       service headers whatever the version, and the rest as data, and
       ``RSVP_Data`` a FLOWSPEC's or an ADSPEC's contents
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a SENDER_TSPEC of no TOKEN_BUCKET_TSPEC in a fragment of service
       1, or a FLOWSPEC's Controlled-Load or Guaranteed service fragment of
       none, or the second of no RSpec, :meth:`RSVP._read_obj_intserv
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_intserv>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2210#section-3.1` has the SENDER_TSPEC contain the global
       TOKEN_BUCKET_TSPEC, and :rfc:`2210#section-3.2.1` and
       :rfc:`2210#section-3.2.2` lay a Controlled-Load fragment out with
       one, and have a Guaranteed one carry a TSpec and an RSpec
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_flowspec`` and
       ``dissect_rsvp_tspec`` check for no parameter
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0 reads Integrated
       Services parameters as data (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an ADSPEC whose first fragment is not the default general
       parameters one, of service 1, or whose fragments are not in service
       number order, whose default fragment lacks a general characterization
       parameter or non-empty Guaranteed service fragment a composed C or D
       term, or with a fragment whose service-specific data is not first, or
       other parameters not by number, :meth:`RSVP._read_obj_intserv
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_intserv>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2210#section-3.3` has the message header and the default
       fragment always present, the fragments in service number order, and
       each fragment's service-specific data first, its other parameters by
       number, the default fragment carry the general characterization
       parameters (:rfc:`2210#section-3.3.2`), and a Guaranteed one the
       composed C and D terms unless it is its header alone
       (:rfc:`2210#section-3.3.3`); a per-service fragment may be omitted
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_adspec`` checks no
       fragment's or parameter's presence or order
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Data`` reads no
       field of an ADSPEC (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an Integrated Services parameter whose length is not its
       format's, :meth:`RSVP._read_intserv_parameter
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_intserv_parameter>`
     - unset
     - it is kept as raw octets and warned of, and refused on construction,
       as :rfc:`2210#section-3.1` gives a TOKEN_BUCKET_TSPEC 5 words,
       :rfc:`2210#section-3.2.2` the Guaranteed service's RSpec 2, and
       :rfc:`2210#section-3.3` each ADSPEC parameter 1
   * -
     - ``wireshark``
     - it is kept as raw octets silently where Wireshark reads the contents
       silently, as ``dissect_rsvp_flowspec``, ``dissect_rsvp_tspec`` and
       ``dissect_rsvp_adspec`` check no parameter length, reading a parameter's fields at their
       offsets whatever it is, out of the octets after a short one; it is
       refused where those run past the message, at which Wireshark throws,
       and kept as unset keeps it where they run past the capture or the
       contents are flagged, as the size row says
       (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is kept as raw octets silently, as Scapy 2.8.0's
       ``RSVP_SenderTSPEC`` reads a SENDER_TSPEC's parameters as data, and
       ``RSVP_Data`` a FLOWSPEC's or an ADSPEC's contents
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, Integrated Services contents whose parameter kept as raw octets
       Wireshark reads past the message, :meth:`RSVP._read_obj_intserv
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_intserv>`
     - unset
     - they are read and built silently, as :mod:`pcapkit` reads no field of
       a parameter kept as raw octets, past or not
   * -
     - ``wireshark``
     - they are refused, and warned of on a rebuild, as
       ``dissect_rsvp_flowspec``, ``dissect_rsvp_tspec`` and
       ``dissect_rsvp_adspec`` read the fields of 126, 128 or 130, or of 4,
       6, 8, 10 or 133 to 136, at their offsets whatever the parameter's
       length or service, and throw past the octets on the wire (:issue:`3296`,
       :file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 reads Integrated Services parameters as data
       (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an Integrated Services parameter number Wireshark gives no
       format, :meth:`RSVP._read_intserv_parameter
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_intserv_parameter>`
     - unset
     - it is read and built silently, its data kept as raw octets, as
       :rfc:`2215#section-2` leaves numbers to the services, and each
       parameter's header gives its length (:rfc:`2210`, appendix 1)
   * -
     - ``wireshark``
     - it is read on and warned of on a parse, a rebuild and a construction,
       and built, as ``dissect_rsvp_flowspec`` flags a number other than 127,
       128 and 130, and ``dissect_rsvp_tspec`` one other than 126, 127 and
       128, with ``ei_rsvp_parameter``, and ``dissect_rsvp_adspec`` one
       other than 4, 6, 8, 10 and 133 to 136 with ``ei_rsvp_adspec_type``
       (:issue:`3354`,
       :file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0 reads Integrated
       Services parameters as data (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a TOKEN_BUCKET_TSPEC rate or bucket size that is not positive and
       finite, a peak rate that is negative or NaN, or a minimum policed unit
       or maximum packet size of zero, or the first above the second,
       :meth:`RSVP._read_intserv_parameter
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_intserv_parameter>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2215#section-3.6` has r and b be positive and neither negative
       zero, infinite nor NaN, p non-negative or positive infinity, and m
       and M positive, m at most M; in a Guaranteed service fragment, a rate,
       bucket size or peak rate below 1 too, as :rfc:`2212` prohibits
       exponents below 127, and a peak rate below the rate, as it has p be
       at least r
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_flowspec`` and
       ``dissect_rsvp_tspec`` check no value (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0 reads Integrated
       Services parameters as data (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, a Guaranteed service RSpec rate below 1, negative or NaN, or below
       the TOKEN_BUCKET_TSPEC rate of its fragment,
       :meth:`RSVP._read_intserv_parameter
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_intserv_parameter>`
       and :meth:`RSVP._read_obj_intserv
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_obj_intserv>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2212` has R be at least r, its sign bit zero and its exponent
       at least 127
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_flowspec`` checks no
       rate (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Data`` reads no
       field of a FLOWSPEC (:file:`scapy/contrib/rsvp.py`)
   * - RSVP, an ADSPEC's composed IS hop count outside 1 to 255, or path
       bandwidth that is negative, infinite or NaN,
       :meth:`RSVP._read_intserv_parameter
       <pcapkit.protocols.application.rsvp.protocol.RSVP._read_intserv_parameter>`
     - unset
     - it is read on and warned of, and refused on construction, as
       :rfc:`2215#section-3.2` has the composed hop count range from 1 to
       255, and :rfc:`2215#section-3.3` allows a bandwidth of valid
       non-negative numbers alone, neither negative zero, infinite nor NaN
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_rsvp_adspec`` checks no
       value (:file:`dissectors/packet-rsvp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no RSVP
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``RSVP_Data`` reads no
       field of an ADSPEC (:file:`scapy/contrib/rsvp.py`)

.. [*] https://en.wikipedia.org/wiki/Resource_Reservation_Protocol
