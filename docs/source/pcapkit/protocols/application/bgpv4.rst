BGPv4 - Border Gateway Protocol 4
=================================

.. module:: pcapkit.protocols.application.bgpv4
.. module:: pcapkit.protocols.application.bgpv4.protocol

:mod:`pcapkit.protocols.application.bgpv4.protocol` holds
:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`, the extractor for the
Border Gateway Protocol 4 (BGP-4) message of :rfc:`4271`, a member of the
:class:`~pcapkit.protocols.application.bgp.protocol.BGP` family, which reads it
under the session state a
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives. The message
header is:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``bgp.marker``             Marker
   ------ ----- -------------------------- ------------------------------------
   16       128 ``bgp.length``             Length of the message
   ------ ----- -------------------------- ------------------------------------
   18       144 ``bgp.type``               Type
   ------ ----- -------------------------- ------------------------------------
   19       152 ``bgp.message``            Message, by Type
   ====== ===== ========================== ====================================

.. versionadded:: 1.13.0

.. raw:: html

   <br />

.. autoclass:: pcapkit.protocols.application.bgpv4.protocol.BGPv4
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __message__
      :no-value:
   .. autoattribute:: __capability__
      :no-value:
   .. autoattribute:: __attribute__
      :no-value:
   .. autoattribute:: _asn_length
   .. autoattribute:: _add_path

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: type

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_message
   .. automethod:: register_capability
   .. automethod:: register_attribute

   .. rubric:: Utilities

   .. automethod:: _mimic_bgp_message
   .. automethod:: _check_bgp_length
   .. automethod:: _read_bgp_message
   .. automethod:: _make_bgp_message
   .. automethod:: _read_msg_unknown
   .. automethod:: _read_msg_open
   .. automethod:: _read_msg_update
   .. automethod:: _read_msg_notification
   .. automethod:: _read_msg_keepalive
   .. automethod:: _read_msg_route_refresh
   .. automethod:: _read_cap_unknown
   .. automethod:: _read_cap_multiprotocol
   .. automethod:: _read_cap_empty
   .. automethod:: _read_cap_graceful_restart
   .. automethod:: _read_cap_four_octet_as
   .. automethod:: _read_cap_add_path
   .. automethod:: _read_attr_unknown
   .. automethod:: _read_attr_origin
   .. automethod:: _read_attr_as_path
   .. automethod:: _read_attr_next_hop
   .. automethod:: _read_attr_integer
   .. automethod:: _read_attr_empty
   .. automethod:: _read_attr_aggregator
   .. automethod:: _read_attr_communities
   .. automethod:: _read_attr_cluster_list
   .. automethod:: _read_attr_mp_reach_nlri
   .. automethod:: _read_attr_mp_unreach_nlri
   .. automethod:: _read_attr_extended_communities
   .. automethod:: _read_attr_large_communities
   .. automethod:: _make_msg_unknown
   .. automethod:: _make_msg_open
   .. automethod:: _make_msg_update
   .. automethod:: _make_msg_notification
   .. automethod:: _make_msg_keepalive
   .. automethod:: _make_msg_route_refresh
   .. automethod:: _make_cap_unknown
   .. automethod:: _make_cap_multiprotocol
   .. automethod:: _make_cap_empty
   .. automethod:: _make_cap_graceful_restart
   .. automethod:: _make_cap_four_octet_as
   .. automethod:: _make_cap_add_path
   .. automethod:: _make_attr_unknown
   .. automethod:: _make_attr_origin
   .. automethod:: _make_attr_as_path
   .. automethod:: _make_attr_next_hop
   .. automethod:: _make_attr_integer
   .. automethod:: _make_attr_empty
   .. automethod:: _make_attr_aggregator
   .. automethod:: _make_attr_communities
   .. automethod:: _make_attr_cluster_list
   .. automethod:: _make_attr_mp_reach_nlri
   .. automethod:: _make_attr_mp_unreach_nlri
   .. automethod:: _make_attr_extended_communities
   .. automethod:: _make_attr_large_communities
   .. automethod:: _import_next_layer
   .. automethod:: _import_next_message
   .. automethod:: _lookup_bgp
   .. automethod:: _read_bgp_parameters
   .. automethod:: _make_bgp_parameters
   .. automethod:: _read_bgp_capabilities
   .. automethod:: _make_bgp_capabilities
   .. automethod:: _read_bgp_capability
   .. automethod:: _mimic_bgp_capability
   .. automethod:: _mimic_bgp_notification
   .. automethod:: _mimic_bgp_items
   .. automethod:: _check_bgp_capability
   .. automethod:: _read_bgp_attributes
   .. automethod:: _make_bgp_attributes
   .. automethod:: _read_bgp_width
   .. automethod:: _make_bgp_width
   .. automethod:: _bgp_context_width
   .. automethod:: _check_bgp_flags
   .. automethod:: _read_bgp_attribute
   .. automethod:: _mimic_bgp_attribute
   .. automethod:: _check_bgp_attribute
   .. automethod:: _check_bgp_attributes
   .. automethod:: _make_bgp_value
   .. automethod:: _read_bgp_routes
   .. automethod:: _read_bgp_prefixes
   .. automethod:: _make_bgp_prefixes
   .. automethod:: _read_bgp_next_hop
   .. automethod:: _make_bgp_next_hop
   .. automethod:: _bgp_add_path
   .. automethod:: _bgp_sequence
   .. automethod:: _check_bgp_size
   .. automethod:: _make_bgp_octets
   .. automethod:: _bgp_name

Messages in One Segment
-----------------------

A whole message after the first in a TCP segment is dissected as a further
:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` layer, the previous
message's payload, as
:class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` chains frames
(:issue:`2536`): an UPDATE followed by a KEEPALIVE reads ``TCP:BGP-4:BGP-4``. A
first message the segment ends inside is refused, so TCP keeps the segment raw.
After each message, the rest of the segment is read as follows:

.. mermaid::

   flowchart TD
       accTitle: BGP Message Chaining
       accDescr {
           Flowchart: after a BGPv4 layer reads the message its Length gives, the rest
           of the segment, if any, is kept as Raw where the parse was told to stop at
           BGP, by protocol='BGP' or layer='Application', or where _opens_whole_message
           finds no header whose Length ends in the rest, the segment ending inside it.
           Past FRAME_LAYER_LIMIT the rest is kept as Raw with a ProtocolWarning, and
           otherwise BGPv4.read reads it as following another: a ProtocolError keeps the
           rest as Raw with the parser's error, and a message read starts the loop
           again.
       }

       M["a BGPv4 layer: the<br/>message its Length gives"] --> S
       S{"the parse told<br/>to stop at BGP?"}
       S -->|"yes: protocol='BGP'<br/>or layer='Application'"| RAW["the rest, if any,<br/>kept as Raw"]
       S -->|no| W{"_opens_whole_message:<br/>a header whose Length<br/>ends in the rest?"}
       W -->|"no: the segment<br/>ends inside it"| RAW
       W -->|yes| F{"past<br/>FRAME_LAYER_LIMIT?"}
       F -->|yes| LIM["the rest kept as Raw,<br/>with a ProtocolWarning"]
       F -->|no| P{"BGPv4.read, as<br/>following another:<br/>does it read?"}
       P -->|"no: a ProtocolError"| ERR["the rest kept as Raw,<br/>with the parser's error"]
       P -->|yes| M

       click W "bgpv4.html#pcapkit.protocols.application.bgpv4.protocol._opens_whole_message"
       click P "bgpv4.html#pcapkit.protocols.application.bgpv4.protocol.BGPv4.read"

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.protocols.application.bgpv4.protocol._opens_whole_message
.. autofunction:: pcapkit.protocols.application.bgpv4.protocol._wireshark_prefixes
.. autofunction:: pcapkit.protocols.application.bgpv4.protocol._wireshark_as_width
.. autofunction:: pcapkit.protocols.application.bgpv4.protocol._wireshark_as_path
.. autofunction:: pcapkit.protocols.application.bgpv4.protocol._wireshark_mp_reach
.. autofunction:: pcapkit.protocols.application.bgpv4.protocol._wireshark_mp_unreach
.. autofunction:: pcapkit.protocols.application.bgpv4.protocol._wireshark_orfs
.. autofunction:: pcapkit.protocols.application.bgpv4.protocol._scapy_capability
.. autofunction:: pcapkit.protocols.application.bgpv4.protocol._scapy_attribute

.. _mimic-mode-bgpv4:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. Wireshark's dissector reads
BGP at TCP port 179 (``proto_reg_handoff_bgp``,
:file:`dissectors/packet-bgp.c`), as Scapy 2.8.0's does
(:file:`scapy/contrib/bgp.py`), and DPKT's at none: its ``TCP`` keeps its
payload as octets, dispatching no port to its ``BGP`` (:file:`dpkt/tcp.py`).
Where an engine reads a value by a layout of its own, as Wireshark and Scapy
take the octets of an AS number and Wireshark detects Path Identifiers, a rule
the value breaks is judged as that engine reads it.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - BGP-4, a message after another in its TCP segment, :meth:`BGPv4.read
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4.read>`
     - unset
     - it is read as a further layer where the segment holds the whole of it,
       by the Length of the one before, and kept as raw octets where the
       segment or the capture ends inside it (:rfc:`4271#section-4.1`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_bgp``, whose ``tcp_dissect_pdus``
       reassembles a message across segments, which :mod:`pcapkit` does not
       follow, as it reads a message within its segment
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0, which reads a message by its
       fields rather than its Length, and an UPDATE's NLRI on to the next
       Marker (``BGPNLRIPacketListField``), which :mod:`pcapkit` does not
       follow, as :rfc:`4271#section-4.1` delimits a message by its Length
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a Marker not all ones, :meth:`BGPv4.read
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4.read>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`4271#section-6.1`)
   * -
     - ``wireshark``
     - that of a message opening the segment is refused, as ``dissect_bgp``
       reads no message there: it scans on for a Marker of all ones, keeping
       the octets before it as a Continuation, which :mod:`pcapkit` does not
       follow, as those octets are no message; that of a later message is as
       unset, as ``dissect_bgp_pdu`` flags it with ``ei_bgp_marker_invalid``
       (:issue:`3316`, :file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is refused, as ``_bgp_dispatcher`` and ``BGP.guess_payload_class``
       take octets that do not open with a Marker of all ones for no message,
       keeping them as ``Raw`` (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a header cut short, a Length below 19, or a message shorter on the
       wire than its Length or than the fixed fields of its Type,
       :meth:`BGPv4.read <pcapkit.protocols.application.bgpv4.protocol.BGPv4.read>`
     - unset
     - it is refused, as no layout is known past it (:rfc:`4271#section-4.1`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_bgp_pdu`` flags a Length below 19 with
       ``ei_bgp_length_invalid`` and reads no further, ``tcp_dissect_pdus``
       waits on the segments that complete a message, and a field past the
       octets throws (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset for a header cut short and a message shorter than the fixed
       fields of its Type, on which Scapy 2.8.0's classes fail; a Length below
       19 or past the octets on the wire it reads on by the fields, which
       :mod:`pcapkit` does not follow, as no layout is known past them
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a message opening its segment that the capture cut short, inside
       a frame whose lengths hold it, :meth:`BGPv4.read
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4.read>`
     - unset
     - it is read, the octets past its header kept as captured, zeros past the
       cut, and rebuilt as captured, save an OPEN the capture holds a Version
       other than 4 of, refused as a whole one is; parsed on its own, it is
       refused (:issue:`3835`, :issue:`3842`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_bgp_pdu``, which reads the octets past
       the header by its Type up to the cut, as ``dissect_tcp`` reassembles no
       segment the capture cut and ``tcp_dissect_pdus`` hands it the message as
       captured; :mod:`pcapkit` does not follow it, as no layout is known past
       the cut (:file:`dissectors/packet-tcp.c`, :file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0, which reads the octets captured
       past the header by the class of its Type, or keeps them as ``Raw`` where
       that class fails on them; :mod:`pcapkit` does not follow it, for the
       reason it does not follow Wireshark (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a Type IANA leaves unassigned or reserves, :meth:`BGPv4.read
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4.read>`
     - unset
     - it is read on, its message kept as raw octets, and warned of, and
       refused on construction (:rfc:`4271#section-6.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_bgp_pdu`` flags none, but
       for the two it reads, Type 6 as a dynamic capability message and Type
       128 as Cisco's ROUTE-REFRESH: each is refused where it is read past the
       message or the capture, which throws (:issue:`3296`), and is as unset
       where it is flagged, as ``bgp_length_is_valid`` flags a Type 6 Length
       over 4096, and ``dissect_bgp_capability_item`` and
       ``dissect_bgp_route_refresh`` a capability and an ORF entry
       (:issue:`3316`, :file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPHeader.guess_payload_class``
       keeps the message of a Type it binds no class to as ``Raw``
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a Length its Type does not take, :meth:`BGPv4._check_bgp_length
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._check_bgp_length>`
     - unset
     - a KEEPALIVE's other than 19 and an OPEN's over 4096 are read on and
       warned of, and refused on construction, as is another message's over
       4096 where the
       :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` says the
       BGP Extended Message capability is not in effect; where it does not
       say, one up to 65535 is read silently (:rfc:`4271#section-6.1`,
       :rfc:`8654#section-4`)
   * -
     - ``wireshark``
     - as unset for a KEEPALIVE and an OPEN, as ``bgp_length_is_valid`` flags
       them (:issue:`3316`); another message's over 4096 is read and built
       silently, as ``bgp_ext_msg``, set by default, takes one up to 65535
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0 checks no Length against
       its Type (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, an OPEN's My Autonomous System 0, Hold Time of 1 or 2, or BGP
       Identifier 0, :meth:`BGPv4._read_msg_open
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_open>`
     - unset
     - each is read on and warned of, and refused on construction
       (:rfc:`7607#section-2`, :rfc:`4271#section-6.2`,
       :rfc:`6286#section-2.2`)
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_bgp_open`` checks none of
       them (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - each is read and built silently, as ``BGPOpen`` checks none of them
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, an OPEN of a version other than 4, or whose Optional Parameters, or
       one of them, run past what holds them, :meth:`BGPv4._read_msg_open
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_open>`
     - unset
     - it is refused, as no layout is known past them, as is one of another
       version the capture cut past its Version, by
       :meth:`BGP._check_bgp_version
       <pcapkit.protocols.application.bgp.protocol.BGP._check_bgp_version>`
       (:rfc:`4271#section-6.2`, :issue:`3234`)
   * -
     - ``wireshark``
     - as unset where ``dissect_bgp_open`` throws reading past them; one of
       another version it reads on as one of version 4, which :mod:`pcapkit`
       does not follow, as :rfc:`4271#section-4.2` lays out version 4 alone
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset for a parameter cut short of its header, on which
       ``BGPOptParam`` fails; another version, an Optional Parameters Length
       past the message, and a parameter past the Optional Parameters Scapy
       2.8.0 reads on, which :mod:`pcapkit` does not follow, as above
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, an OPEN of the extended Optional Parameters format,
       :meth:`BGPv4._read_msg_open
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_open>`
     - unset
     - it is read where a non-zero Non-Ext OP Len is followed by a Non-Ext OP
       Type of 255, its Parameter Lengths being of two octets
       (:rfc:`9072#section-2`); a rule its parameters or capabilities break
       warns as below
   * -
     - ``wireshark``
     - a rule its parameters or capabilities break is as unset, as
       ``dissect_bgp_open`` reads their Parameter Lengths as of one octet, so
       misreads each, taken as flagging it; it throws on a well-formed one
       carrying a capability, which :mod:`pcapkit` does not follow, as
       :rfc:`9072#section-2` defines the format
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - a rule its parameters or capabilities break is read and built silently,
       as Scapy 2.8.0 knows no such format and reads the octets by the other,
       flagging nothing; it fails on some well-formed ones, one of no
       parameters among them, which :mod:`pcapkit` does not follow, as
       :rfc:`9072#section-2` defines the format (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, octets past an OPEN's Optional Parameters, :meth:`BGPv4._read_msg_open
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_open>`
     - unset
     - they are kept as ``remainder``, and warned of on a parse, a rebuild and
       a construction, which builds them, as no rule covers them
   * -
     - ``wireshark``
     - they are read and built silently, as ``dissect_bgp_open`` stops at the
       end of the Optional Parameters (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - they are read and built silently, as ``BGPOpen`` flags nothing past its
       Optional Parameters (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, an OPEN's Optional Parameter other than Capabilities,
       :meth:`BGPv4._read_bgp_parameters
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_bgp_parameters>`
     - unset
     - it is read on, its value kept as octets, and warned of, and refused on
       construction, Authentication Information being deprecated
       (:rfc:`4271#section-6.2`, :rfc:`4271#appendix-A`, :rfc:`9072#section-3`)
   * -
     - ``wireshark``
     - Authentication Information, and an empty parameter of another Type, are
       read and built silently, as ``dissect_bgp_open`` steps over them;
       another is as unset, as it never steps past that value and misreads it
       as further parameters, taken as flagging it, even where that misreading
       throws, which :mod:`pcapkit` does not follow, as the Parameter Length
       delimits the value (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPOptParam`` reads Authentication
       Information by ``BGPAuthenticationInformation`` and keeps another's
       value as ``Raw``, flagging neither, and in the extended format, as above
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, an empty Capabilities parameter, :meth:`BGPv4._read_bgp_capabilities
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_bgp_capabilities>`
     - unset
     - it reads as no capabilities and is warned of, and refused on
       construction (:rfc:`5492#section-4`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_bgp_open`` finds no
       capability in it and flags nothing; as unset in the extended format
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPOptParam`` reads no capability
       from it, and in the extended format, as above
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a capability running past its Capabilities parameter,
       :meth:`BGPv4._read_bgp_capabilities
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_bgp_capabilities>`
     - unset
     - the parameter's value is kept as raw octets and warned of, and refused
       on construction (:rfc:`5492#section-4`)
   * -
     - ``wireshark``
     - it is refused where ``dissect_bgp_capability_item`` reads the
       capability past the message, which throws (:issue:`3296`); as unset
       where it reads it on within the message, and in the extended format
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is refused where the parameter is short of its first capability's
       Capability Code and Length or of the fixed fields Scapy 2.8.0 reads
       that one by
       (:data:`~pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_CAPABILITY_FIXED`),
       as those fail, whichever capability runs past; read and built silently
       otherwise, and in the extended format, as above, as ``BGPOptParam``
       reads a parameter's first capability no further than the parameter and
       keeps the rest as ``Raw``, flagging neither; where ``BGPCapORF`` fails
       on an Outbound Route Filtering capability, :mod:`pcapkit` does not
       follow, decoding no format of one, as below
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a capability value breaking its format,
       :meth:`BGPv4._read_bgp_capability
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_bgp_capability>`
     - unset
     - it is kept as raw octets and warned of, and refused on construction
       (:rfc:`5492#section-4`)
   * -
     - ``wireshark``
     - it is refused where ``dissect_bgp_capability_item`` reads a Graceful
       Restart capability's last address family past the message, which
       throws (:issue:`3296`); as unset where it flags the length, of a
       Graceful Restart capability short of an address family, an ADD-PATH
       capability not of whole address families, and one of a length
       :data:`~pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_CAPABILITY_FIXED`
       fixes, where it reads the last address family on past the value, and
       in the extended format; read and built silently otherwise
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is refused where it is its parameter's first, of a code
       :data:`~pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_CAPABILITY_FIXED`
       lists, and the parameter is short of the fixed fields Scapy 2.8.0 reads
       it by, as those fail; read and built silently otherwise, and in the
       extended format, as above, as Scapy flags nothing where ``BGPOptParam``
       keeps it as ``Raw``, not being its parameter's first, ``BGPCapGeneric``
       keeps it as octets, or its class reads its fields on past its Length
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a capability's Send/Receive outside 1 to 3, AS number 0, or
       Graceful Restart reserved bits set, :meth:`BGPv4._check_bgp_capability
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._check_bgp_capability>`
     - unset
     - each is read on and warned of, and refused on construction
       (:rfc:`7911#section-4`, :rfc:`7607#section-2`, :rfc:`4724#section-3`)
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_bgp_capability_item``
       checks none of them; as unset in the extended format
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - each is read and built silently, as Scapy 2.8.0 checks none of them,
       whether it reads the capability by its fields, keeps it as octets or as
       ``Raw``, or reads on past its Length, and in the extended format, as
       above (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a Graceful Restart capability of no address family,
       :meth:`BGPv4._check_bgp_capability
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._check_bgp_capability>`
     - unset
     - it is read and built silently, as :rfc:`4724#section-3` allows it
   * -
     - ``wireshark``
     - it warns on a parse, a rebuild and a construction, and is built, as
       ``dissect_bgp_capability_item`` flags it with
       ``ei_bgp_cap_gr_helper_mode_only`` (:pr:`3359`); as unset in the
       extended format (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPCapGracefulRestart`` flags
       nothing (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, an UPDATE's Withdrawn Routes, path attributes, or one of them,
       running past what holds them, :meth:`BGPv4._read_msg_update
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_update>`
     - unset
     - it is refused, as no layout is known past them (:rfc:`4271#section-6.3`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_bgp_update`` and ``dissect_bgp_path_attr`` throw
       reading past each, or flag an attribute past the path attributes
       (:issue:`3316`, :file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset for Withdrawn Routes past the message and an attribute header
       cut short, on which ``BGPUpdate`` fails; a Total Path Attribute Length
       past the message, or an attribute past the path attributes, Scapy 2.8.0
       reads on, which :mod:`pcapkit` does not follow, as no layout is known
       past them (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, Attribute Flags, :meth:`BGPv4._check_bgp_flags
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._check_bgp_flags>`
     - unset
     - unused bits set, the Partial bit of an attribute not optional
       transitive, Optional and Transitive bits not those of a known Type
       Code's category, and the Optional bit clear on another, are read on and
       warned of, and refused on construction (:rfc:`4271#section-6.3`,
       :rfc:`7606#section-3`)
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_bgp_path_attr`` checks
       none of them (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - each is read and built silently, as ``BGPPathAttr`` checks none of them
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, an attribute value breaking its format,
       :meth:`BGPv4._read_bgp_attribute
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_bgp_attribute>`
     - unset
     - it is kept as raw octets and warned of, and refused on construction,
       an MP_REACH_NLRI or MP_UNREACH_NLRI of a malformed prefix included
       (:rfc:`7606#section-7`)
   * -
     - ``wireshark``
     - it is refused where ``dissect_bgp_path_attr`` reads it past the
       message, which throws (:issue:`3296`); as unset where it flags it: a
       length
       :data:`~pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_ATTRIBUTE_FIXED`
       or
       :data:`~pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_ATTRIBUTE_ITEM`
       does not take, an AS path the width ``heuristic_as2_or_4_from_as_path``
       guesses for its AS numbers, where no
       :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives it,
       does not lay out, an MP_REACH_NLRI whose Reserved it reads as a Number
       of SNPAs other than 0 or whose next hop it flags, and a prefix it flags,
       as for the NLRI below; read and built silently otherwise
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is refused where the class ``_PathAttrPacketField`` reads it by
       fails: its fixed fields run past the value
       (:data:`~pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_ATTRIBUTE_FIXED`),
       an AS_PATH leaves octets over that are no whole AS number of the width
       it takes, as below, an AS4_PATH or CLUSTER_LIST is not of whole
       four-octet numbers past the header it reads, an extended community is
       cut short of the class it names or names none of 0x81 or 0x82
       (:data:`~pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_EXTENDED_COMMUNITY_FIXED`),
       or an MP_REACH_NLRI or MP_UNREACH_NLRI is cut short of the fields it
       reads; otherwise it is kept as raw octets, and read and built silently,
       as Scapy reads it without a warning (:file:`scapy/contrib/bgp.py`): as
       ``Raw`` where its Type Code is outside
       :data:`~pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_ATTRIBUTES`,
       and elsewhere by that class, which :mod:`pcapkit` does not follow, as no
       data model holds the value so read, such as a segment read on past it or
       an MP_REACH_NLRI's Reserved read from its next hop
       (:data:`~pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_NEXT_HOPS`),
       a segment's Length counting its AS numbers and an MP_REACH_NLRI's Length
       of Next Hop Network Address its next hop's octets
       (:rfc:`4271#section-4.3`, :rfc:`4760#section-3`)
   * - BGP-4, an ORIGIN IANA leaves unassigned, AS number 0 in an AS path or an
       aggregator, a confederation segment in an AS4_PATH, or an
       MP_REACH_NLRI's non-zero Reserved or second next hop that is no
       link-local address, :meth:`BGPv4._check_bgp_attribute
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._check_bgp_attribute>`
     - unset
     - each is read on and warned of, and refused on construction
       (:rfc:`4271#section-6.3`, :rfc:`7607#section-2`, :rfc:`6793#section-6`,
       :rfc:`4760#section-3`, :rfc:`2545#section-3`)
   * -
     - ``wireshark``
     - each is read and built silently where ``dissect_bgp_path_attr`` reads
       the value so, as it checks none of them; it is refused where Wireshark
       reads the value past the message, and as unset where it flags it, as
       above (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - each is read and built silently, as Scapy 2.8.0 checks none of them
       and reads the value without a warning; it is refused where Scapy fails
       on the value, as above (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, an attribute value breaking no rule, :meth:`BGPv4._check_bgp_attribute
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._check_bgp_attribute>`
     - unset
     - it is read and built silently
   * -
     - ``wireshark``
     - it is refused where ``dissect_bgp_path_attr`` reads it past the
       message, as above (:issue:`3296`); where it flags it, it warns on a
       parse, a rebuild and a construction, and is built (:pr:`3359`); read
       and built silently otherwise (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is refused where Scapy 2.8.0 fails on it, as above, as on an
       AS4_PATH of two segments, which ``BGPPAAS4Path`` reads as one; read and
       built silently otherwise (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a capability or a path attribute of a code, or the next hop and
       NLRI of an address family, that :mod:`pcapkit` decodes no format of,
       :meth:`BGPv4._read_bgp_capability
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_bgp_capability>`,
       :meth:`BGPv4._read_bgp_attribute
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_bgp_attribute>`
     - unset
     - it is kept as octets, and read and built silently by the length that
       delimits it, as a speaker ignores a capability it does not recognise,
       and accepts or quietly ignores an optional attribute it does not
       (:rfc:`5492#section-3`, :rfc:`4271#section-5`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_bgp_capability_item`` and
       ``dissect_bgp_path_attr``, which decode many of them and flag what
       breaks the formats they read, as they do Type Code 99, which
       ``BGPTYPE_LINK_STATE_OLD_ATTR`` reads as BGP-LS's, as implementations
       sent it before IANA's assignment, and an MP_REACH_NLRI's next hop of an
       address family they know no length of, as AFI 3's, which :mod:`pcapkit`
       does not follow, as it decodes none of them, reading each as a value it
       does not recognise (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0 where its class for one reads
       fields past it, as ``BGPCapORF`` does an Outbound Route Filtering
       capability (Codes 3 and 130) and ``BGPPAIPv6AddressSpecificExtComm`` an
       IPv6 Address Specific Extended Community (Type Code 25), keeping the
       message as ``Raw``, which :mod:`pcapkit` does not follow, as above
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, an attribute appearing more than once, a mandatory one missing, or
       an AS4_PATH or AS4_AGGREGATOR where AS numbers are of four octets,
       :meth:`BGPv4._check_bgp_attributes
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._check_bgp_attributes>`
     - unset
     - each is read on and warned of, and refused on construction, a
       mandatory attribute being missing from an UPDATE carrying NLRI or an
       MP_REACH_NLRI (:rfc:`4271#section-6.3`, :rfc:`4760#section-3`,
       :rfc:`6793#section-6`)
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_bgp_update`` checks none
       of them (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - each is read and built silently, as ``BGPUpdate`` checks none of them
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, Withdrawn Routes or NLRI, :meth:`BGPv4._read_bgp_routes
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_bgp_routes>`
     - unset
     - those holding a malformed prefix are kept as raw octets and warned of,
       and refused on construction (:rfc:`7606#section-5.3`)
   * -
     - ``wireshark``
     - they are refused where ``decode_prefix4`` reads a prefix past the
       message, which throws (:issue:`3296`), as it reads them with the Path
       Identifiers ``detect_add_path_prefix46`` detects; where it flags a
       prefix length over 32, or a last prefix runs past them, those holding
       a malformed prefix are as unset (:issue:`3316`), and well-formed ones
       warn on a parse, a rebuild and a construction, and are built
       (:pr:`3359`); read and built silently otherwise, an NLRI after no
       path attributes included, which Wireshark does not read. It reads
       nothing of an UPDATE past a Withdrawn Routes prefix it flags, which
       :mod:`pcapkit` does not follow, as the Withdrawn Routes Length delimits
       them (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - they are read and built silently, as ``BGPNLRIPacketListField`` reads
       any prefix, ``BGPFieldIPv4`` filling one cut short with zeros
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, the octets of an AS number, :meth:`BGPv4._read_bgp_width
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_bgp_width>`
     - unset
     - they are those the
       :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives;
       without it, those that alone lay out an UPDATE's first AS_PATH, an
       AGGREGATOR of six or eight octets picking where both do; where nothing
       picks, an AS_PATH is kept as raw octets, and an empty one, which needs
       no width, is read at two, as AS numbers are of four octets only where
       both speakers advertise it (:rfc:`6793#section-4`)
   * -
     - ``wireshark``
     - an AS_PATH's are those the
       :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives,
       as the ``bgp_asn_len`` preference sets them; without it, those
       ``heuristic_as2_or_4_from_as_path`` guesses for each AS_PATH, as
       :func:`~pcapkit.protocols.application.bgpv4.protocol._wireshark_as_width`
       works out, the AS_PATH being kept as raw octets where its segments at
       them do not end at its end, which Wireshark flags with
       ``ei_bgp_attr_as_path_as_len_err``, and an empty one's two, as unset;
       a construction builds each at its own, so, without it, one of a single
       AS number of 65536 or more whose third octet is 1 to 4, built at four,
       reads back as raw octets, as the heuristic guesses two: Wireshark reads
       65792, ``0201 0001 0100``, as AS 1 and an empty AS_SET, which breaks
       the format (:rfc:`7606#section-7.2`), and flags 197000,
       ``0201 0003 0188``, as above. An AGGREGATOR's are those its own length
       gives, as ``dissect_bgp_path_attr`` reads it whatever the preference; a
       value breaking its format at them is as above
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - an AS_PATH's are two, as Scapy 2.8.0 reads them with
       ``bgp_module_conf.use_2_bytes_asn`` set, its default, or those the
       :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives,
       as setting or clearing it does; an AGGREGATOR's are two whatever it is,
       as ``BGPPAAggregator`` reads a ``ShortField``; a value breaking its
       format at them, as an AS_PATH of four-octet ones does, is kept as raw
       octets and read and built silently, or refused where Scapy fails on
       it, as above (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, prefixes carrying a Path Identifier, :meth:`BGPv4._bgp_add_path
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._bgp_add_path>`
     - unset
     - they are those of the families the
       :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` lists;
       without it, none (:rfc:`7911#section-3`)
   * -
     - ``wireshark``
     - as unset, departing from ``detect_add_path_prefix46``, which detects
       Path Identifiers by the octets of the prefixes, which :mod:`pcapkit`
       does not follow, as the ADD-PATH capability settles them
       (:rfc:`7911#section-4`); prefixes so misread are refused or flagged as
       above (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from ``BGPNLRIPacketListField``, which detects them
       as Wireshark does, which :mod:`pcapkit` does not follow, as the ADD-PATH
       capability settles them (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a NOTIFICATION's Error Code IANA leaves unassigned or reserves,
       :meth:`BGPv4._read_msg_notification
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_notification>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`4271#section-4.5`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_bgp_notification`` flags it with
       ``ei_bgp_notify_minor_unknown`` (:issue:`3316`); it flags one IANA
       assigns that
       :data:`~pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_ERROR_CODES`
       lacks too, which warns on a parse, a rebuild and a construction, and is
       built (:pr:`3359`, :file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPNotification`` reads any Error
       Code (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a NOTIFICATION's Error Subcode IANA leaves unassigned or
       deprecates, :meth:`BGPv4._read_msg_notification
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_notification>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`4271#section-4.5`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_bgp_notification`` names
       an unknown one without flagging it (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPNotification`` reads any Error
       Subcode (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a NOTIFICATION's Data, :meth:`BGPv4._read_msg_notification
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_notification>`
     - unset
     - it is kept as octets, and read and built silently
   * -
     - ``wireshark``
     - it is refused where ``dissect_bgp_notification`` reads an Unsupported
       Capability error's Data as capabilities past the message, which throws
       (:issue:`3296`); it warns on a parse, a rebuild and a construction, and
       is built, where ``dissect_bgp_capability_item`` flags one of those
       capabilities, or a Bad Peer AS error's, read as one integer, is over
       four octets (:pr:`3359`); read and built silently otherwise
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPNotification`` keeps it as
       octets (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, a ROUTE-REFRESH's Message Subtype IANA leaves unassigned or
       reserves, :meth:`BGPv4._read_msg_route_refresh
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_route_refresh>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7313#section-5`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_bgp_route_refresh`` flags
       no subtype (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - it is read and built silently, as ``BGPRouteRefresh`` reads any
       subtype (:file:`scapy/contrib/bgp.py`)
   * - BGP-4, octets past a ROUTE-REFRESH's SAFI,
       :meth:`BGPv4._read_msg_route_refresh
       <pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_route_refresh>`
     - unset
     - those of a BoRR or an EoRR are kept as octets and warned of, and
       refused on construction (:rfc:`7313#section-5`); those of another, its
       ORF entries (:rfc:`5291#section-4`), are kept as octets silently
   * -
     - ``wireshark``
     - they are refused where ``dissect_bgp_route_refresh`` reads them as ORF
       entries past the message, which throws, whatever the subtype
       (:issue:`3296`); where it flags an ORF type, an action or a prefix
       length, those of a BoRR or an EoRR are as unset (:issue:`3316`), and
       those of another warn on a parse, a rebuild and a construction, and
       are built (:pr:`3359`); read and built silently otherwise
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - they are refused where ``BGPORF``, reading them as one ORF, fails:
       short of its four-octet header, holding a CP-ORF entry, or short of an
       Address Prefix ORF entry's fixed fields, which
       ``BGPORFEntryPacketListField`` sizes by its Maximum Length octet; read
       and built silently otherwise, a BoRR's or an EoRR's too
       (:file:`scapy/contrib/bgp.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.application.bgpv4.schema

.. autoclass:: pcapkit.protocols.application.bgpv4.schema.BGPv4
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.bgpv4.schema.bgp_message_length

Data Models
-----------

.. module:: pcapkit.protocols.application.bgpv4.data

.. autoclass:: pcapkit.protocols.application.bgpv4.data.BGPv4
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Message
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Open
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.OptionalParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Capability
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.CapabilityValue
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.MultiprotocolExtensions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.GracefulRestart
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.GracefulRestartFamily
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.FourOctetAS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.AddPath
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.AddPathFamily
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Update
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Prefix
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.PathAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.AttributeValue
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Origin
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.ASPath
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.ASPathSegment
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Address
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Integer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Aggregator
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Communities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.ClusterList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.ExtendedCommunities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.LargeCommunities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.LargeCommunity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.MPReachNLRI
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.MPUnreachNLRI
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.Notification
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.bgpv4.data.RouteRefresh
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.bgpv4.const

The header constants every member shares are the family's, on
:ref:`its page <bgp-constants>`.

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_VERSION

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_MINIMUM
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_EXTENDED_LENGTH

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_FLAG_OPTIONAL

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_FLAG_TRANSITIVE

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_FLAG_PARTIAL

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_FLAG_EXTENDED_LENGTH

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_FLAG_UNUSED

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_WELL_KNOWN
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_OPTIONAL_TRANSITIVE
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_OPTIONAL_NON_TRANSITIVE
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_ATTRIBUTE_FIXED
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_ATTRIBUTE_ITEM
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_CAPABILITY_FIXED
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_PREFIX_FAMILIES
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_PREFIX_SAFIS
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_ATTRIBUTE_FIXED
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_ATTRIBUTE_ITEM
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_CAPABILITY_FIXED
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_ERROR_CODES
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_CAPABILITY_FIXED
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_ATTRIBUTES
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_ATTRIBUTE_FIXED
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_NEXT_HOPS
   :no-value:

.. autodata:: pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_EXTENDED_COMMUNITY_FIXED
   :no-value:
