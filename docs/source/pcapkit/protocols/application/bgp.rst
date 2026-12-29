BGP - Border Gateway Protocol
=============================

.. module:: pcapkit.protocols.application.bgp
.. module:: pcapkit.protocols.application.bgp.protocol

:mod:`pcapkit.protocols.application.bgp.protocol` contains
:class:`~pcapkit.protocols.application.bgp.protocol.BGP`, an abstract base class for
the Border Gateway Protocol family [*]_, and
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`, the session state
its members read messages under. The concrete versions live in modules of their
own, each named as Appendix 3 of :rfc:`1267` names it, and BGP-1 by its Version:

.. list-table::
   :header-rows: 1

   * - Version
     - Class
     - Specification
     - TCP port
   * - 1
     - :class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`
     - :rfc:`1105`
     - 179
   * - 2
     - :class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`
     - :rfc:`1163`
     - 179
   * - 3
     - :class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3`
     - :rfc:`1267`
     - 179
   * - 4
     - :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`
     - :rfc:`4271`
     - 179

The base holds what the members share, the refusals of a header and of an OPEN of
another version, and, as BGP-2 and BGP-3 lay their messages out alike but for the
OPEN, the readers and builders of their header, UPDATE and NOTIFICATION and the
checks of their OPEN and UPDATE; :mod:`~pcapkit.protocols.application.bgp.data`
holds the data models of the UPDATE and the NOTIFICATION.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.bgp.protocol.BGP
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

   .. automethod:: __init__
   .. automethod:: __length_hint__
   .. automethod:: __new__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _make_classful_empty
   .. automethod:: _check_bgp_header
   .. automethod:: _check_bgp_version
   .. automethod:: _peek
   .. automethod:: _version_of
   .. automethod:: _import_next_layer
   .. automethod:: _import_next_message
   .. automethod:: _check_classful_header
   .. automethod:: _read_classful_message
   .. automethod:: _make_classful_message
   .. automethod:: _make_classful_length
   .. automethod:: _check_classful_open
   .. automethod:: _read_classful_update
   .. automethod:: _make_classful_update
   .. automethod:: _read_classful_attributes
   .. automethod:: _make_classful_attributes
   .. automethod:: _check_classful_flags
   .. automethod:: _read_classful_origin
   .. automethod:: _make_classful_origin
   .. automethod:: _read_classful_as_path
   .. automethod:: _make_classful_as_path
   .. automethod:: _read_classful_next_hop
   .. automethod:: _make_classful_next_hop
   .. automethod:: _read_classful_metric
   .. automethod:: _make_classful_metric
   .. automethod:: _check_classful_attributes
   .. automethod:: _read_classful_notification
   .. automethod:: _make_classful_notification
   .. automethod:: _check_classful_address
   .. automethod:: _make_classful_octets
   .. automethod:: _classful_items
   .. automethod:: _member_of_version
   .. automethod:: _construction_member

Version Dispatch
----------------

Parsing octets through the base, or building it from fields, gives the member its
``version`` keyword names; without it, fields are refused, since no field picks a
member (:issue:`2574`), and octets give the member
:meth:`~pcapkit.protocols.application.bgp.protocol.BGP._version_of` finds, an empty
packet being refused whatever the context names, as no message is empty
(:issue:`3948`). A BGP-1
message carries its Version in its header (:rfc:`1105#section-3.1`), so octets
whose two-octet Marker is all ones, Length 8 to 1024, Version 1 and Type 1 to 5
give :class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`, unless the
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` names a later
version: its Marker need be all ones only in an OPEN or with no authentication
(:rfc:`1163#section-4.1`, :rfc:`1267#section-4.1`), so may open so by chance,
which the Length and the Type make rare. From BGP-2 on, a message
carries its Version in an OPEN alone, at the octet each version keeps there so
that speakers can negotiate one (:rfc:`1163#section-7`, :rfc:`1267#section-7`),
so an OPEN gives the member of its Version, and another message the one the
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` names, else
:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`. Octets of no BGP-1
header, a BGP-1 message of another Length or Type among them, are read as a later
version's unless the context names version 1, by the member that refuses or warns
of what breaks its header, and an OPEN of Version 1 is refused, as a BGP-1 OPEN
carries no Version (:rfc:`1105#section-3.2`). Parsing a member, ``version`` must be its
own (:issue:`2840`), and each member refuses an OPEN of another Version.
:meth:`~pcapkit.protocols.application.bgp.protocol.BGP._member_of_version` maps
``1`` to ``4`` to BGPv1 to BGPv4, and refuses any other version.
:meth:`~pcapkit.protocols.application.bgp.protocol.BGP.from_data` picks the member
by the class of the data model it is handed, and refuses a :obj:`dict`, as no key of
one names a version. TCP port 179 (:rfc:`1105#section-1`, :rfc:`1163#section-2`,
:rfc:`1267#section-2`, :rfc:`4271#section-8.2.1`) binds the base, which makes the
switch:

.. mermaid::

   flowchart TD
       accTitle: The BGP Member for Octets or Fields
       accDescr {
           Flowchart: BGP(...) on octets at TCP port 179, or on fields, gives the
           member a version keyword of 1 to 4 names. Without one, fields are
           refused, as no version is given to build with, and so are empty octets;
           octets of a BGP-1 header,
           a two-octet Marker of all ones, a Length of 8 to 1024, a Version of 1 and
           a Type of 1 to 5, give BGPv1 unless a BGPContext names a later version;
           octets of an OPEN whose Version is read give the member of its Version;
           other octets give the member a BGPContext's version names, else BGPv4.
       }

       IN["BGP(...): octets at<br/>TCP port 179, or fields"] --> K{"a version<br/>keyword?"}
       K -->|"yes: 1 to 4"| M["its member"]
       K -->|"no: fields"| NO["refused: no<br/>version to build with"]
       K -->|"no: octets"| E{"empty?"}
       E -->|yes| NE["refused: an empty<br/>packet names no member"]
       E -->|no| H{"a BGP-1 header,<br/>Marker ff ff, Length 8 to 1024,<br/>Version 1, Type 1 to 5,<br/>and no BGPContext of 2 to 4?"}
       H -->|yes| V1["BGPv1"]
       H -->|no| O{"an OPEN,<br/>its Version read?"}
       O -->|yes| V["the member<br/>of its Version"]
       O -->|no| C{"a BGPContext<br/>naming a version?"}
       C -->|yes| CV["that member"]
       C -->|no| B4["BGPv4"]

       click H "bgp.html#pcapkit.protocols.application.bgp.protocol.BGP._version_of"
       click O "bgp.html#pcapkit.protocols.application.bgp.protocol.BGP._version_of"

.. _bgp-messages-in-one-segment:

Messages in One Segment
-----------------------

A whole message after the first in a TCP segment is dissected as a further layer of
the member that read the first, the previous message's payload, as
:class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` chains frames
(:issue:`2536`): a BGP-2 OPEN followed by a KEEPALIVE reads ``TCP:BGP-2:BGP-2``. A
first message the segment ends inside is refused, so TCP keeps the segment raw.
After each message, the rest of the segment is read as follows:

.. mermaid::

   flowchart TD
       accTitle: BGP Message Chaining
       accDescr {
           Flowchart: after a member's layer reads the message its Length gives, the
           rest of the segment, if any, is kept as Raw where the parse was told to stop
           at BGP, by protocol='BGP' or layer='Application', or where
           _import_next_layer finds no header whose Length ends in the rest, the
           segment ending inside it. Past FRAME_LAYER_LIMIT the rest is kept as Raw
           with a ProtocolWarning, and otherwise the member's read reads it as
           following another: a ProtocolError keeps the rest as Raw with the parser's
           error, and a message read starts the loop again.
       }

       M["a member's layer: the<br/>message its Length gives"] --> S
       S{"the parse told<br/>to stop at BGP?"}
       S -->|"yes: protocol='BGP'<br/>or layer='Application'"| RAW["the rest, if any,<br/>kept as Raw"]
       S -->|no| W{"_import_next_layer:<br/>a header whose Length<br/>ends in the rest?"}
       W -->|"no: the segment<br/>ends inside it"| RAW
       W -->|yes| F{"past<br/>FRAME_LAYER_LIMIT?"}
       F -->|yes| LIM["the rest kept as Raw,<br/>with a ProtocolWarning"]
       F -->|no| P{"the member's read,<br/>as following another:<br/>does it read?"}
       P -->|"no: a ProtocolError"| ERR["the rest kept as Raw,<br/>with the parser's error"]
       P -->|yes| M

       click W "bgp.html#pcapkit.protocols.application.bgp.protocol.BGP._import_next_layer"

Session State
-------------

What the octets of a message do not say, a
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives: the version
of a message other than an OPEN, and the capabilities both speakers of a BGP-4
session advertise in their OPEN messages (:rfc:`5492#section-3`), which settle the
octets of an AS number (:rfc:`6793#section-4`), whether a message other than an
OPEN or a KEEPALIVE may be longer than 4096 octets (:rfc:`8654#section-4`), and the
address families whose prefixes carry a Path Identifier (:rfc:`7911#section-3`):

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.bgp.protocol import BGPContext

   extraction = pcapkit.extract('bgp.pcap', context=BGPContext(four_octet_as=True))

Without one, a message other than an OPEN is read as BGP-4, and, as
:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` reads it, the octets of
an AS number are those that alone lay out an UPDATE's first AS_PATH, an AGGREGATOR
of six or eight octets picking where both do; where nothing picks, an AS_PATH is
kept as raw octets, and an empty one is read at two. Under :envvar:`PCAPKIT_MIMIC`
``wireshark`` and ``scapy``, they are those its engine takes, as
:ref:`mimic-mode-bgpv4` has it. A Length up to 65535 is taken, and no prefix
carries a Path Identifier.

.. autoclass:: pcapkit.protocols.application.bgp.protocol.BGPContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: version
   .. autoproperty:: four_octet_as
   .. autoproperty:: extended_message
   .. autoproperty:: add_path

   .. rubric:: Methods

   .. automethod:: protocol

   .. rubric:: Data Models

   .. automethod:: __repr__

.. _mimic-mode-bgp:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names, by the
rules on :ref:`Engine Support <mimic-mode>`. Wireshark's dissector and Scapy
2.8.0's read BGP at TCP port 179 by the layout of BGP-4 alone, whose header
:rfc:`1163#section-4.1` and :rfc:`1267#section-4.1` lay out alike and
:rfc:`1105#section-3.1` otherwise, so that neither reads a BGP-1 message, and
DPKT's at none: its ``TCP`` keeps its payload as octets, dispatching no port to
its ``BGP`` (:file:`dpkt/tcp.py`).

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - BGP-1, the member of a message, :meth:`BGP._version_of
       <pcapkit.protocols.application.bgp.protocol.BGP._version_of>`
     - unset
     - one whose two-octet Marker is all ones, Length 8 to 1024, Version 1 and
       Type 1 to 5 is read by BGPv1 unless a BGPContext names a later version,
       and other octets as a later version's unless one names version 1
       (:rfc:`1105#section-3.1`, :rfc:`1163#section-4.1`)
   * -
     - ``wireshark``
     - as unset: tshark 5.0.1 reads no BGP-1 message, as ``dissect_bgp`` scans
       for a 16-octet Marker of all ones, which a BGP-1 header does not hold
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset: Scapy 2.8.0 reads no BGP-1 message, as ``_bgp_dispatcher``
       keeps octets of no 16-octet Marker of all ones as ``Raw``
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-1, a message after another in its TCP segment,
       :meth:`BGPv1._import_next_layer
       <pcapkit.protocols.application.bgpv1.protocol.BGPv1._import_next_layer>`
     - unset
     - it is read as a further layer of the BGPv1 that read the one before
       where the segment holds the whole of it, by its Length, and kept as raw
       octets where the segment ends inside it (:rfc:`1105#section-3.1`)
   * -
     - ``wireshark``
     - as unset, as tshark 5.0.1 reads no BGP-1 message
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 reads no BGP-1 message
   * - BGP-1, each rule its header and messages are refused or warned of by,
       :meth:`BGPv1.read <pcapkit.protocols.application.bgpv1.protocol.BGPv1.read>`
     - unset
     - as the class docstring lists: refused where no layout is known past it,
       and read on and warned of, and refused on construction, where it breaks
       a format or value rule (:rfc:`1105#section-3`, :rfc:`1105#section-5`)
   * -
     - ``wireshark``
     - as unset, as tshark 5.0.1 reads no BGP-1 message
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 reads no BGP-1 message
   * - BGP-2 and BGP-3, the member of a message, :meth:`BGP.__new__
       <pcapkit.protocols.application.bgp.protocol.BGP.__new__>`
     - unset
     - an OPEN gives the member of its Version, and another message that of the
       :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`'s
       ``version``, else BGPv4 (:rfc:`1163#section-7`, :rfc:`1267#section-7`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_bgp_pdu``, which reads every message
       by the layout of BGP-4 whatever an OPEN's Version; :mod:`pcapkit` does
       not follow it, as :rfc:`1163` and :rfc:`1267` lay the OPEN and the
       UPDATE out otherwise, so the fields it reads are not theirs
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0, whose classes read every message
       by the layout of BGP-4; :mod:`pcapkit` does not follow it, for the
       reason it does not follow Wireshark (:file:`scapy/contrib/bgp.py`)
   * - BGP-2 and BGP-3, a message after another in its TCP segment,
       :meth:`BGP._import_next_layer
       <pcapkit.protocols.application.bgp.protocol.BGP._import_next_layer>`
     - unset
     - it is read as a further layer of the member that read the one before
       where the segment holds the whole of it, by the Length of the one
       before, and kept as raw octets where the segment ends inside it
       (:rfc:`1163#section-4.1`, :rfc:`1267#section-4.1`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_bgp`` hands each message by its Length to
       ``dissect_bgp_pdu``, which reads a later one's Marker as the Marker row
       has it; departing from it where its ``tcp_dissect_pdus`` reassembles a
       message across segments, which :mod:`pcapkit` does not follow, as it
       reads a message within its segment, and where it reads on past a
       message :mod:`pcapkit` refuses: from the next Marker of all ones after
       one opening the segment whose Marker is not, and by the Length of one it
       throws on. :mod:`pcapkit` keeps the rest of the segment with the refused
       message, as the ``Raw`` that replaces a refused layer takes no further
       layer (:ref:`protocol-family-refusals`), so no message is read past it
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0, which reads a message by the
       fields of BGP-4 rather than by its Length, which :mod:`pcapkit` does not
       follow, as :rfc:`1163#section-4.1` and :rfc:`1267#section-4.1` delimit a
       message by its Length (:file:`scapy/contrib/bgp.py`)
   * - BGP-2 and BGP-3, a Marker not all ones, :meth:`BGP._check_classful_header
       <pcapkit.protocols.application.bgp.protocol.BGP._check_classful_header>`
     - unset
     - that of an OPEN is read on and warned of, and refused on construction;
       another message's is read silently, as the authentication the OPEN names
       may compute it (:rfc:`1163#section-4.1`, :rfc:`1267#section-4.1`)
   * -
     - ``wireshark``
     - that of a message opening the segment is refused, as ``dissect_bgp``
       reads no message there, scanning on for a Marker of all ones; that of a
       later message is flagged, as ``dissect_bgp_pdu`` flags it with
       ``ei_bgp_marker_invalid`` and reads on: an OPEN's, which
       :rfc:`1163#section-4.1` and :rfc:`1267#section-4.1` refuse, is as unset
       (:issue:`3316`), and another's, which they allow where the OPEN of its
       connection carries an Authentication Code, is warned of and built
       (:issue:`3354`), as :mod:`pcapkit` learns nothing from that OPEN
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is refused, as ``_bgp_dispatcher`` and ``BGP.guess_payload_class``
       take the octets for no message, keeping them as ``Raw``
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-2 and BGP-3, a Type other than 1 to 4, :meth:`BGP._check_classful_header
       <pcapkit.protocols.application.bgp.protocol.BGP._check_classful_header>`
     - unset
     - it is read on, its message kept as raw octets, and warned of, and refused
       on construction (:rfc:`1163#section-6.1`, :rfc:`1267#section-6.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_bgp_pdu`` flags no Type, but
       for the three it reads as BGP-4 lays them out, Type 5 and Type 128 as a
       ROUTE-REFRESH and Type 6 as a dynamic capability message: each is as
       :ref:`mimic-mode-bgpv4` has BGP-4's Type 6 and Type 128, refused where
       it is read past the message or the capture, which throws
       (:issue:`3296`), and as unset where it is flagged (:issue:`3316`,
       :file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPHeader.guess_payload_class`` keeps
       the message of a Type it binds no class to as ``Raw``, but for Type 5,
       which ``BGPRouteRefresh`` reads: one of one to three octets is refused,
       short of its AFI, subtype and SAFI, and its ORFs as
       :ref:`mimic-mode-bgpv4` has BGP-4's (:file:`scapy/contrib/bgp.py`)
   * - BGP-2 and BGP-3, a Length over 4096, a KEEPALIVE's other than 19, or an
       UPDATE's below 37, :meth:`BGP._check_classful_header
       <pcapkit.protocols.application.bgp.protocol.BGP._check_classful_header>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`1163#section-4.3`, :rfc:`1163#section-6.1`,
       :rfc:`1267#section-4.3`, :rfc:`1267#section-6.1`)
   * -
     - ``wireshark``
     - as unset for a KEEPALIVE, an OPEN and a message of Type 6, as
       ``bgp_length_is_valid`` flags them (:issue:`3316`); another message's
       over 4096, and an UPDATE's from 23 to 36, are read and built silently,
       as ``bgp_ext_msg``, set by default, takes one up to 65535, and
       ``bgp_length_is_valid`` an UPDATE of 19 octets or more; an UPDATE's
       below 23 is refused, as ``dissect_bgp_update`` reads its Total Path
       Attribute Length past the message, which throws (:issue:`3296`,
       :file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0 checks no Length against
       its Type, but for an UPDATE's below 23, which is refused, as
       ``BGPUpdate`` fails short of its ``path_attr_len``
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-2 and BGP-3, a header cut short, a Length below 19, a message shorter on the
       wire than its Length or than the fixed fields of its Type, or one
       opening its segment that the capture cut short inside a frame whose
       lengths hold it, :meth:`BGP._check_bgp_header
       <pcapkit.protocols.application.bgp.protocol.BGP._check_bgp_header>`
     - unset
     - as for BGP-4: the first four are refused, as no layout is known past
       them (:rfc:`1163#section-4`, :rfc:`1267#section-4`), and the last is read, the octets past its
       header kept as captured, zeros past the cut (:issue:`3835`,
       :issue:`3842`)
   * -
     - ``wireshark``
     - as for BGP-4, as :ref:`mimic-mode-bgpv4` has it, since ``dissect_bgp_pdu``
       reads the header alike, and a message by the fixed fields BGP-4 gives
       its Type: :meth:`BGP._check_classful_header
       <pcapkit.protocols.application.bgp.protocol.BGP._check_classful_header>`
       refuses as well a BGP-2 OPEN below 29 octets and an UPDATE below 23,
       which ``dissect_bgp_open`` and ``dissect_bgp_update`` read past, which
       throws, after another message whatever its Marker, as ``dissect_bgp_pdu``
       reads on past one it flags (:issue:`3296`, :file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as for BGP-4, as :ref:`mimic-mode-bgpv4` has it, since Scapy 2.8.0 reads
       the header alike, and its classes fail on such a message, and read one
       by the fixed fields BGP-4 gives its Type: :meth:`BGP._check_classful_header
       <pcapkit.protocols.application.bgp.protocol.BGP._check_classful_header>`
       refuses as well a BGP-2 OPEN below 29 octets and an UPDATE below 23, on
       which ``BGPOpen`` and ``BGPUpdate`` fail (:file:`scapy/contrib/bgp.py`)
   * - BGP-2 and BGP-3, an OPEN of a version other than the member's, :meth:`BGP._check_bgp_version
       <pcapkit.protocols.application.bgp.protocol.BGP._check_bgp_version>`
     - unset
     - it is refused, cut or whole once the capture holds its Version, as a
       version naming another layout is structural (:issue:`3234`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_bgp_open``, which reads an OPEN of any
       Version by the layout of version 4; :mod:`pcapkit` does not follow it, as
       :rfc:`1163#section-4.2` lays out version 2 alone, and :rfc:`1267#section-4.2`
       version 3
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0, whose ``BGPOpen`` reads one of any
       Version by that layout, for the reason it does not follow Wireshark
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-2, the octets past the header, :meth:`BGPv2.read
       <pcapkit.protocols.application.bgpv2.protocol.BGPv2.read>`
     - unset
     - an OPEN's, an UPDATE's and a NOTIFICATION's are read by their fields
       (:rfc:`1163#section-4.2`, :rfc:`1163#section-4.3`,
       :rfc:`1163#section-4.5`), and another Type's kept as raw octets
       (:rfc:`1163#section-4`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_bgp_pdu``, which reads them by the
       layout BGP-4 gives their Type: an OPEN's Authentication Code and Data as
       a BGP Identifier and Optional Parameters, throwing on one of no
       Authentication Data; an UPDATE's Total Path Attributes Length as its
       Withdrawn Routes Length, flagging or throwing on what follows; the Data
       of a NOTIFICATION by subcodes :rfc:`1163` does not define; and messages
       of Types 5, 6 and 128; :mod:`pcapkit` does not follow it, as those are
       not the fields :rfc:`1163#section-4` lays out, but for what it does
       with an UPDATE so read, as the UPDATE row has it
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0, whose classes read them by the
       layout BGP-4 gives their Type, keeping an OPEN of fewer than ten octets
       past its header and an UPDATE they fail on as ``Raw``; :mod:`pcapkit`
       does not follow it, for the reason it does not follow Wireshark
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-3, the octets past the header, :meth:`BGPv3.read
       <pcapkit.protocols.application.bgpv3.protocol.BGPv3.read>`
     - unset
     - an OPEN's, an UPDATE's and a NOTIFICATION's are read by their fields
       (:rfc:`1267#section-4.2`, :rfc:`1267#section-4.3`,
       :rfc:`1267#section-4.5`), and another Type's kept as raw octets
       (:rfc:`1267#section-4`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_bgp_pdu``, which reads them by the
       layout BGP-4 gives their Type, as it reads BGP-2's; :mod:`pcapkit` does
       not follow it, as those are not the fields :rfc:`1267#section-4` lays
       out, but for what it does with an UPDATE so read, as the UPDATE row has
       it (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0, whose classes read them by the
       layout BGP-4 gives their Type, for the reason it does not follow
       Wireshark (:file:`scapy/contrib/bgp.py`)
   * - BGP-2 and BGP-3, an UPDATE, :meth:`BGP._read_classful_update
       <pcapkit.protocols.application.bgp.protocol.BGP._read_classful_update>`
     - unset
     - it is read by its fields, as the octets past the header row has it
       (:rfc:`1163#section-4.3`, :rfc:`1267#section-4.3`)
   * -
     - ``wireshark``
     - warned of and built where ``dissect_bgp_update``, reading it as BGP-4's,
       flags the path attributes it reads as withdrawn routes, as a prefix
       length over 32 (:issue:`3316`, :issue:`3354`); refused where it reads
       them, or the Total Path Attribute Length after them, past the message,
       which throws (:issue:`3296`), that length being read where they end,
       unflagged where the last runs past their length; read silently where
       that length is zero; and otherwise as Wireshark reads
       the networks as BGP-4's path attributes and NLRI, as
       :ref:`mimic-mode-bgpv4` has those of BGP-4 (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, as the octets past the header row has it
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-3, a BGP Identifier that is no host address, :meth:`BGPv3._read_open
       <pcapkit.protocols.application.bgpv3.protocol.BGPv3._read_open>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`1267#section-6.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_bgp_open`` reads the octets
       BGP-3 gives it as the BGP Identifier of BGP-4, which lies alike, and
       checks no value of it (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPOpen`` reads those octets as its
       ``bgp_id``, an ``IPField`` (:file:`scapy/contrib/bgp.py`)
   * - BGP-2 and BGP-3, each other rule the fields past the header are refused or warned of by,
       :meth:`BGPv2.read <pcapkit.protocols.application.bgpv2.protocol.BGPv2.read>`
       and :meth:`BGPv3.read <pcapkit.protocols.application.bgpv3.protocol.BGPv3.read>`
     - unset
     - as the class docstrings list: refused where no layout is known past it,
       and read on and warned of, and refused on construction, where it breaks
       a format or value rule (:rfc:`1163#section-6`, :rfc:`1267#section-6`)
   * -
     - ``wireshark``
     - as unset, as what ``dissect_bgp_pdu`` flags or throws on there is its
       reading of the fields by the layout of BGP-4, which judges none of these
       rules (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 reads the fields by the layout of BGP-4, which
       judges none of these rules (:file:`scapy/contrib/bgp.py`)

Data Models
-----------

.. module:: pcapkit.protocols.application.bgp.data

.. autoclass:: pcapkit.protocols.application.bgp.data.Message
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgp.data.Update
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgp.data.PathAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgp.data.AttributeValue
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgp.data.Origin
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgp.data.ASPath
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgp.data.Address
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgp.data.Integer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgp.data.Notification
   :members:
   :show-inheritance:

.. _bgp-constants:

Constants
---------

.. module:: pcapkit.protocols.application.bgp.const

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_MARKER

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_MAX_LENGTH

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV1_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV1_MARKER

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV1_MAX_LENGTH

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV1_MINIMUM
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV1_DIRECTIONS

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV1_HOP_LENGTH

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV1_ROUTE_LENGTH

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV1_NOTIFICATION_DATA
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_OPTIONAL

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_TRANSITIVE

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_PARTIAL

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_EXTENDED_LENGTH

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_UNUSED

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV2_MINIMUM
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV3_MINIMUM
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.const.BGPV4_MINIMUM
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_UPDATE_MINIMUM

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_WELL_KNOWN
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_MANDATORY

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_FIXED
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSES

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_RESERVED

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.bgp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.bgp.mimic.MIMIC_RULES
   :no-value:

.. autofunction:: pcapkit.protocols.application.bgp.mimic._wireshark_orfs
.. autofunction:: pcapkit.protocols.application.bgp.mimic._mimic_bgp_message

Auxiliary Data
--------------

.. autodata:: pcapkit.protocols.application.bgp.protocol._MEMBERS
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Border_Gateway_Protocol
