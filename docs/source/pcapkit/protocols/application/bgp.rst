BGP - Border Gateway Protocol
=============================

.. module:: pcapkit.protocols.application.bgp
.. module:: pcapkit.protocols.application.bgp.protocol

:mod:`pcapkit.protocols.application.bgp.protocol` contains
:class:`~pcapkit.protocols.application.bgp.protocol.BGP`, an abstract base class for
the Border Gateway Protocol family [*]_, and
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`, the session state
its members read messages under. The concrete versions live in modules of their
own, each named as Appendix 3 of :rfc:`1267` names it:

.. list-table::
   :header-rows: 1

   * - Version
     - Class
     - Specification
     - TCP port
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

BGP-2 and BGP-3 lay their messages out alike but for the OPEN, so the base holds
the readers and builders of the others, and
:mod:`~pcapkit.protocols.application.bgp.data` their data models.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.bgp.protocol.BGP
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

   .. automethod:: __init__
   .. automethod:: __new__

   .. rubric:: Utilities

   .. automethod:: _make_classful_empty
   .. automethod:: _version_of
   .. automethod:: _member_of_version
   .. automethod:: _construction_member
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

Version Dispatch
----------------

Parsing octets through the base, or building it from fields, gives the member its
``version`` keyword names; without it, fields are refused, since no field picks a
member (:issue:`2574`), and octets give the member
:meth:`~pcapkit.protocols.application.bgp.protocol.BGP._version_of` finds. A
message carries its Version in an OPEN alone, at the octet each version keeps
there so that speakers can negotiate one (:rfc:`1163#section-7`,
:rfc:`1267#section-7`), so an OPEN gives the member of its Version, and another
message the one the
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` names, else
:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`. Parsing a member,
``version`` must be its own (:issue:`2840`), and each member refuses an OPEN of
another Version.
:meth:`~pcapkit.protocols.application.bgp.protocol.BGP._member_of_version` maps
``2``, ``3`` and ``4`` to BGPv2, BGPv3 and BGPv4, and refuses any other version.
:meth:`~pcapkit.protocols.application.bgp.protocol.BGP.from_data` picks the member
by the class of the data model it is handed, and refuses a :obj:`dict`, as no key of
one names a version. TCP port 179 (:rfc:`1163#section-2`, :rfc:`1267#section-2`,
:rfc:`4271#section-8.2.1`) binds the base, which makes the switch:

.. mermaid::

   flowchart TD
       IN["BGP(...): octets at<br/>TCP port 179, or fields"] --> K{"a version<br/>keyword?"}
       K -->|"yes: 2, 3 or 4"| M["its member"]
       K -->|"no: fields"| NO["refused: no<br/>version to build with"]
       K -->|"no: octets"| O{"an OPEN,<br/>its Version read?"}
       O -->|yes| V["the member<br/>of its Version"]
       O -->|no| C{"a BGPContext<br/>naming a version?"}
       C -->|yes| CV["that member"]
       C -->|no| B4["BGPv4"]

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

Under :envvar:`PCAPKIT_MIMIC`, BGP-2 and BGP-3 read as unset, by the rules on
:ref:`Engine Support <mimic-mode>`: no engine reads them by their own layout.
Wireshark's dissector and Scapy 2.8.0's read BGP at TCP port 179 by that of BGP-4
alone (:file:`dissectors/packet-bgp.c`, :file:`scapy/contrib/bgp.py`), and DPKT's
at none: its ``TCP`` keeps its payload as octets, dispatching no port to its
``BGP`` (:file:`dpkt/tcp.py`).

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - BGP-2 and BGP-3, the member of a message, :meth:`BGP.__new__
       <pcapkit.protocols.application.bgp.protocol.BGP.__new__>`
     - unset
     - an OPEN gives the member of its Version, and another message that of the
       :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`'s
       ``version``, else BGPv4 (:rfc:`1163#section-7`, :rfc:`1267#section-7`)
   * -
     - ``wireshark``
     - as unset, departing from ``dissect_bgp_pdu``, which reads every message
       by the layout of BGP-4 whatever an OPEN's Version: it marks a BGP-2 OPEN
       malformed, and reads a BGP-3 OPEN's Authentication Code as its Optional
       Parameters Length and an UPDATE's Total Path Attributes Length as its
       Withdrawn Routes Length; :mod:`pcapkit` does not follow it, as
       :rfc:`1163` and :rfc:`1267` lay these messages out otherwise, so the
       fields it reads are not theirs (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0, whose classes read every message
       by the layout of BGP-4: it keeps a BGP-2 OPEN and an UPDATE past their
       header as ``Raw``, and reads a BGP-3 OPEN as a BGP-4 one; :mod:`pcapkit`
       does not follow it, for the reason it does not follow Wireshark
       (:file:`scapy/contrib/bgp.py`)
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
     - as unset, departing from ``dissect_bgp``, whose ``tcp_dissect_pdus``
       reassembles a message across segments, which :mod:`pcapkit` does not
       follow, as it reads a message within its segment
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, departing from Scapy 2.8.0, which reads the message by the
       layout of BGP-4, for the reason the row above gives
       (:file:`scapy/contrib/bgp.py`)
   * - BGP-2 and BGP-3, each rule a message is refused or warned of by,
       :meth:`BGPv2.read <pcapkit.protocols.application.bgpv2.protocol.BGPv2.read>`
       and :meth:`BGPv3.read <pcapkit.protocols.application.bgpv3.protocol.BGPv3.read>`
     - unset
     - as the class docstrings list: refused where no layout is known past it,
       and read on and warned of, and refused on construction, where it breaks
       a format or value rule (:rfc:`1163#section-6`, :rfc:`1267#section-6`)
   * -
     - ``wireshark``
     - as unset, as what ``dissect_bgp_pdu`` flags or throws on is its reading
       of the message by the layout of BGP-4, which judges none of these rules
       (:file:`dissectors/packet-bgp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``TCP`` dispatches no port to its ``BGP``
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 reads the message by the layout of BGP-4, which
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

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_OPTIONAL

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_TRANSITIVE

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_PARTIAL

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_EXTENDED_LENGTH

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_FLAG_UNUSED

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_UPDATE_MINIMUM

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_WELL_KNOWN
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_MANDATORY

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_FIXED
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSES

.. autodata:: pcapkit.protocols.application.bgp.const.BGP_CLASSFUL_RESERVED

Auxiliary Data
--------------

.. autodata:: pcapkit.protocols.application.bgp.protocol._MEMBERS
   :no-value:

.. autodata:: pcapkit.protocols.application.bgp.protocol._MODELS
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Border_Gateway_Protocol
