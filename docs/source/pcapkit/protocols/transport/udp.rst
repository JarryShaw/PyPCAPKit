UDP - User Datagram Protocol
============================

.. module:: pcapkit.protocols.transport.udp
.. module:: pcapkit.protocols.transport.udp.protocol

:mod:`pcapkit.protocols.transport.udp.protocol` contains
:class:`~pcapkit.protocols.transport.udp.protocol.UDP` only,
which implements the extractor for User Datagram Protocol
(UDP) [*]_, whose structure is:

======= ========= ===================== ===============================
Octets      Bits        Name                    Description
======= ========= ===================== ===============================
  0           0   ``udp.srcport``             Source Port
  2          16   ``udp.dstport``             Destination Port
  4          32   ``udp.len``                 Length (header included)
  6          48   ``udp.checksum``            Checksum
======= ========= ===================== ===============================

A datagram's next layer is looked up by its ports.
:attr:`UDP.__dstport__ <pcapkit.protocols.transport.udp.protocol.UDP.__dstport__>`
holds a protocol whose RFC assigns it a destination port alone, as
:rfc:`7510#section-3` sends MPLS-in-UDP to port ``6635`` from an entropy value:

.. mermaid::

   flowchart TD
       accTitle: UDP Port Dispatch
       accDescr {
           Flowchart: a destination port UDP.__dstport__ holds gives its protocol,
           whatever the source port. Otherwise UDP.__proto__ gives the lower port's
           protocol where it holds the lower port, else the higher port's where it holds
           the higher port, and else Raw, recording the lower port.
       }

       DST{"UDP.__dstport__ holds<br/>the destination port?"}
       DST -->|yes| BOUND["its protocol,<br/>whatever the source port"]
       DST -->|no| LOW{"UDP.__proto__ holds<br/>the lower port?"}
       LOW -->|yes| LOWP["the lower port's protocol"]
       LOW -->|no| HIGH{"UDP.__proto__ holds<br/>the higher port?"}
       HIGH -->|yes| HIGHP["the higher port's protocol"]
       HIGH -->|no| RAW["Raw, recording the lower port"]

Under :envvar:`PCAPKIT_MIMIC` ``wireshark``, the two are looked up as one, by the
lower port unless only the higher is bound, as :ref:`Mimic Mode <mimic-mode-udp>`
has it.

The octets past the Length are the surplus area, read as UDP options
(:rfc:`9868`) where a receiver processes them, and kept whole as the trailer
otherwise:

.. mermaid::

   flowchart TD
       accTitle: UDP Surplus Area
       accDescr {
           Flowchart: a surplus area whose alignment octets are not zero, or whose OCS
           fails, is kept whole as the trailer, as is one holding a Length that under- or
           overruns it, an UNSAFE kind UDP.__option__ holds no entry for, a FRAG of a
           Length but 10 or 12, a second FRAG, or a Frag. Start before the FRAG's end or
           past the area.
           So is one whose octets after EOL are not zero, one with a FRAG beside user data,
           or one with an UNSAFE option and no FRAG, each of which warns.
           Otherwise its options are read, a malformed SAFE one, or a repeat of a kind that
           does not repeat, as unassigned, the zeros after EOL are the trailer, and a FRAG
           holds the fragment data from its Frag. Start on.
       }

       PAD{"alignment octets zero,<br/>OCS passes?"}
       PAD -->|no| KEEP["the whole area as the trailer"]
       PAD -->|yes| SPLIT{"every Length fits,<br/>no UNSAFE kind unregistered,<br/>at most one FRAG, well formed?"}
       SPLIT -->|no| KEEP
       SPLIT -->|yes| ZERO{"octets after EOL zero,<br/>a FRAG beside no user data,<br/>an UNSAFE option beside a FRAG?"}
       ZERO -->|"no, warns"| KEEP
       ZERO -->|yes| READ["options, a malformed SAFE one or a repeat<br/>as unassigned;<br/>the zeros after EOL as the trailer;<br/>a FRAG holding its fragment data"]

Each option :rfc:`9868#section-11` and :rfc:`9868#section-12` lay out is read at its
fields. A FRAG ends the options area at its Frag. Start, and holds the fragment data
from there to the end of the datagram (:rfc:`9868#section-11.4`); it needs the user
data empty, and an UNSAFE option needs a FRAG, which hides both from a legacy receiver
(:rfc:`9868#section-12`), so the area is kept whole otherwise, with a warning, and
refused on construction with :envvar:`PCAPKIT_MIMIC` unset. UCMP and UENC, which
:rfc:`9868` reserves with no format, keep their contents as octets, as AUTH does, and a
UENC beside an AUTH warns. Fragments are reassembled by
:class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP`.
Of a kind but FRAG, NOP, EXP and UEXP, a receiver interprets the first instance
alone (:rfc:`9868#section-10`), so a later one is read as unassigned and warned of,
as is a repeated EXP ExID and a run of more than seven NOPs
(:rfc:`9868#section-11.2`), each on construction too with :envvar:`PCAPKIT_MIMIC`
unset, as the RFC only advises the sender against them. Under
:envvar:`PCAPKIT_CHECKSUM_VERIFY`, an APC records whether its CRC32c holds over the
user data, taken in network byte order, and one longer than its layout fails
(:rfc:`9868#section-11.3`); an EXP's ExID is a member of
:class:`~pcapkit.const.udp.exid.ExID` where IANA records it for UDP.

Under every engine, :meth:`UDP.make <pcapkit.protocols.transport.udp.protocol.UDP.make>`
refuses options its reader would leave unread with :envvar:`PCAPKIT_MIMIC` unset: a
malformed or second FRAG or a Frag. Start out of place, an UNSAFE kind with no entry, a
Length that does not fit, a failing OCS, a zero OCS beside a UDP checksum, or a Length
that does not end at the payload. It writes a FRAG's fragment data last, at a Frag.
Start computed where not given, and refuses one given elsewhere, which would read the
options after it as fragment data. The sender rules it warns of -- option order, octets
after EOL not zero, an extended format at 254 or less, a FRAG beside user data, an
UNSAFE option with no FRAG -- are refused only with :envvar:`PCAPKIT_MIMIC` unset, as
each engine leaves the area unread and so reads none of them back.

.. autoclass:: pcapkit.protocols.transport.udp.protocol.UDP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. autoattribute:: __proto__
      :no-value:

   .. autoattribute:: __proto_bits__

   .. autoattribute:: __proto_key__
      :no-value:

   .. autoattribute:: __dstport__
      :no-value:

   .. autoattribute:: __option__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: src
   .. autoproperty:: dst

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_dstport
   .. automethod:: register_option
   .. automethod:: analyze_datagram
   .. automethod:: index_member

   .. rubric:: Utilities

   .. automethod:: _read_surplus
   .. automethod:: _make_surplus
   .. automethod:: _read_opt_unassigned
   .. automethod:: _read_opt_eol
   .. automethod:: _read_opt_nop
   .. automethod:: _read_opt_apc
   .. automethod:: _read_opt_frag
   .. automethod:: _read_opt_mds
   .. automethod:: _read_opt_mrds
   .. automethod:: _read_opt_echo
   .. automethod:: _read_opt_time
   .. automethod:: _read_opt_auth
   .. automethod:: _read_opt_exp
   .. automethod:: _read_opt_ucmp
   .. automethod:: _read_opt_uenc
   .. automethod:: _make_opt_unassigned
   .. automethod:: _make_opt_eol
   .. automethod:: _make_opt_nop
   .. automethod:: _make_opt_apc
   .. automethod:: _make_opt_frag
   .. automethod:: _make_opt_mds
   .. automethod:: _make_opt_mrds
   .. automethod:: _make_opt_echo
   .. automethod:: _make_opt_time
   .. automethod:: _make_opt_auth
   .. automethod:: _make_opt_exp
   .. automethod:: _make_opt_ucmp
   .. automethod:: _make_opt_uenc
   .. automethod:: _check_options
   .. automethod:: _make_udp_options
   .. automethod:: _make_data

.. _mimic-mode-udp:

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
   * - UDP, a next layer by destination port,
       :attr:`UDP.__dstport__
       <pcapkit.protocols.transport.udp.protocol.UDP.__dstport__>`
     - unset
     - a datagram to a port it holds is read as that port's protocol, whatever
       its source port, and one from such a port to another is looked up in
       :attr:`UDP.__proto__
       <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`, as
       :rfc:`7510#section-3` sends MPLS-in-UDP to port 6635 from an entropy
       value
   * -
     - ``wireshark``
     - it is looked up with :attr:`UDP.__proto__
       <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>` as one, by the
       lower port unless only the higher is bound, as ``decode_udp_ports``
       tries the lower port and then the higher in ``udp.port``, where
       ``proto_reg_handoff_mpls`` registers 6635
       (:file:`dissectors/packet-udp.c`, :file:`dissectors/packet-mpls.c`)
   * -
     - ``dpkt``
     - as unset, though ``UDP`` binds no port, keeping every payload as octets,
       which :mod:`pcapkit` does not follow, as IANA and the RFCs assign each
       port it holds (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 binds ``MPLS`` to destination port 6635 alone
       (:file:`scapy/contrib/mpls.py`); but ``Packet.guess_payload_class`` takes
       the first binding a datagram matches, so it hands one to 6635 from port
       53 to ``DNS`` where ``DNS`` was bound first, as when ``load_contrib``
       follows ``scapy.all``, which :mod:`pcapkit` does not follow, as that
       order is Scapy's import order, which the datagram does not carry
       (:file:`scapy/packet.py`)
   * - UDP, a Length below the header's 8 octets, :meth:`UDP.read
       <pcapkit.protocols.transport.udp.protocol.UDP.read>`
     - unset
     - it is read on and warned of, and refused on construction, the rest of
       the datagram its payload, kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw` as no Length bounds
       it (:rfc:`768`); a Length of 0 is a jumbogram's, and is read silently,
       on a datagram over 65,535 octets, as declared rather than as captured,
       in an IPv6 packet, which only a Jumbo Payload option sizes so, or in no
       IP layer, as on construction (:rfc:`2675#section-4`)
   * -
     - ``wireshark``
     - as unset, as ``dissect`` flags it as ``udp.length.bad`` and dissects no
       payload, taking a zero for a jumbogram's beside an IPv6 source alone
       (:file:`dissectors/packet-udp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``UDP`` reads no Length, its data the
       rest of the datagram (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``UDP.extract_padding`` cuts the
       payload at the Length less 8, a negative index, with no warning
       (:file:`scapy/layers/inet.py`)
   * - UDP, the surplus area as options, :meth:`UDP._read_surplus
       <pcapkit.protocols.transport.udp.protocol.UDP._read_surplus>`
     - unset
     - it is read as UDP options where :rfc:`9868#section-14` has a receiver
       process them, the zeros after their EOL kept as the trailer and a FRAG's
       fragment data as its own, and kept whole as the trailer otherwise
   * -
     - ``wireshark``
     - it is kept whole as the trailer, as ``decode_udp_ports`` hands on the
       octets the Length counts alone and reads no options, FRAG and the UNSAFE
       ones included, nor reassembles fragments (:file:`dissectors/packet-udp.c`)
   * -
     - ``dpkt``
     - it is kept whole as the trailer, as ``UDP`` reads no Length or options,
       FRAG and the UNSAFE ones included, keeping the area in its data
       (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is kept whole as the trailer, as ``UDP.extract_padding`` keeps the
       area as padding and reads no options, FRAG and the UNSAFE ones included
       (:file:`scapy/layers/inet.py`)
   * - UDP FRAG reassembly, a fragment, :meth:`UDP.reassembly
       <pcapkit.foundation.reassembly.udp.reassembly.UDP.reassembly>`
     - unset
     - it is buffered by addresses, ports and Identification, and the original
       datagram is reported once its fragments fill it, its UNSAFE options read
       without warning (:rfc:`9868#section-11.4`, :rfc:`9868#section-12`)
   * -
     - ``wireshark``
     - it is ignored, and no datagram is reported, as ``dissect`` returns on a
       fragment's Length of 8, handing nothing on, and reassembles no fragment
       (:file:`dissectors/packet-udp.c`)
   * -
     - ``dpkt``
     - it is ignored, as ``UDP`` reads no options (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is ignored, as ``UDP.extract_padding`` keeps the area as padding and
       nothing reassembles it (:file:`scapy/layers/inet.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.transport.udp.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.transport.udp``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.transport.udp.schema.UDP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.UnassignedOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.EndOfOptionList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.NoOperation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.AdditionalPayloadChecksum
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.Fragmentation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.MaximumDatagramSize
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.MaximumReassembledDatagramSize
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.Echo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.Timestamp
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.Authentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.Experimental
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.Compression
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.schema.Encryption
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.transport.udp.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.transport.udp``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.transport.udp.data.UDP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.UnassignedOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.EndOfOptionList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.NoOperation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.AdditionalPayloadChecksum
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.Fragmentation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.MaximumDatagramSize
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.MaximumReassembledDatagramSize
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.Echo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.Timestamp
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.Authentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.Experimental
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.Compression
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.udp.data.Encryption
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.transport.udp.const

.. versionadded:: 1.13.0

:mod:`pcapkit.protocols.transport.udp.const` holds the lengths and kind ranges of
the UDP options (:rfc:`9868`).

.. autodata:: pcapkit.protocols.transport.udp.const.EXTENDED_LENGTH

.. autodata:: pcapkit.protocols.transport.udp.const.UNSAFE_KIND_MIN

.. autodata:: pcapkit.protocols.transport.udp.const.MUST_SUPPORT
   :no-value:

.. autodata:: pcapkit.protocols.transport.udp.const.OPTION_LENGTHS
   :no-value:

.. autodata:: pcapkit.protocols.transport.udp.const.EXID_KINDS
   :no-value:

.. autodata:: pcapkit.protocols.transport.udp.const.REPEATABLE
   :no-value:

.. autodata:: pcapkit.protocols.transport.udp.const.NOP_RUN_MAX

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.transport.udp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.transport.udp.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/User_Datagram_Protocol
