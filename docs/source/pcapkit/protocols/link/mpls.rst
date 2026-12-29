MPLS - Multiprotocol Label Switching
====================================

.. module:: pcapkit.protocols.link.mpls
.. module:: pcapkit.protocols.link.mpls.protocol

:mod:`pcapkit.protocols.link.mpls.protocol` contains
:class:`~pcapkit.protocols.link.mpls.protocol.MPLS`, which implements the
extractor for the Multiprotocol Label Switching (MPLS) label stack [*]_ of
:rfc:`3032`, a run of label stack entries whose structure is:

.. table::

   ====== ===== ======================= ===================================
   Octets Bits  Name                    Description
   ====== ===== ======================= ===================================
   0          0 ``mpls.stack``          Label Stack Entries
   0          0 ``mpls.stack.label``    Label
   2         20 ``mpls.stack.tc``       Traffic Class
   2         23 ``mpls.stack.s``        Bottom of Stack
   3         24 ``mpls.stack.ttl``      Time to Live
   ====== ===== ======================= ===================================

Ethernet, and each layer dispatching on an EtherType as it does, hands it the
payload of EtherType ``0x8847`` and ``0x8848`` (:rfc:`3032#section-5`,
:rfc:`5332#section-4`), and PPP that of protocol ``0x0281`` and ``0x0283``
(:rfc:`3032#section-4.3`), though :rfc:`5332#section-5` now sends every labelled
packet on ``0x0281``. A pcap or PCAP-NG capture of LinkType ``219`` holds it as
its link layer, IPv4 and IPv6 hand it the payload of protocol ``137``
(:rfc:`4023#section-3`, :rfc:`5332#section-7`), and UDP that of a datagram to
port ``6635`` (:rfc:`7510#section-3`). The stack runs through the first entry with
its S bit set, and what each entry is follows from the entries before it:

.. mermaid::

   flowchart TD
       accTitle: MPLS Stack Entry Kinds
       accDescr {
           Flowchart: an entry within a network action sub-stack, as the NASL of its
           Format B entry counts, is Format D, AdditionalData, within the additional
           data of the opcode before, as its NAL counts, and Format C, SubsequentOpcode,
           otherwise. Outside one, the entry before it decides: after an Extension Label
           it is an extended special-purpose label, after an Entropy Label Indicator an
           Entropy Label, after an MPLS Network Actions label Format B, InitialOpcode,
           and after any other, or none, a label.
       }

       N{"within a network action sub-stack,<br/>as the NASL of its Format B entry counts?"}
       N -->|yes| A{"within the additional data of the<br/>opcode before, as its NAL counts?"}
       A -->|yes| D["Format D,<br/>AdditionalData"]
       A -->|no| C["Format C,<br/>SubsequentOpcode"]
       N -->|no| P{"the entry before it"}
       P -->|"an Extension Label"| X["an extended<br/>special-purpose label"]
       P -->|"an Entropy Label Indicator"| E["an Entropy Label"]
       P -->|"an MPLS Network Actions label"| B["Format B,<br/>InitialOpcode"]
       P -->|"any other, or none"| L["a label"]

The entry at its bottom decides what follows:

.. mermaid::

   flowchart TD
       accTitle: MPLS Next-Layer Dispatch
       accDescr {
           Flowchart: mpls.stack runs through the entry with S set, and a bottom entry
           that is an extended special-purpose label, an Entropy Label, or a Format B, C
           or D entry leaves Raw. A label at the bottom goes through MPLS.__proto__: 0,
           IPv4 Explicit NULL, gives IPv4, 2, IPv6 Explicit NULL, gives IPv6, and any
           other, unless registered, Raw.
       }

       S["mpls.stack, through<br/>the entry with S set"] --> X{"the bottom entry a label, not an extended<br/>special-purpose one or an Entropy Label?"}
       X -->|"no: an extended special-purpose label,<br/>an Entropy Label, or a Format B, C or D entry"| RAW["Raw"]
       X -->|yes| L{"MPLS.__proto__, by<br/>the label at the bottom"}
       L -->|"0, IPv4 Explicit NULL"| V4["IPv4"]
       L -->|"2, IPv6 Explicit NULL"| V6["IPv6"]
       L -->|"any other, unless<br/>registered"| RAW

A label right after an Extension Label is read as an
:class:`~pcapkit.const.mpls.extended_label.ExtendedLabel` member, any other below
16, an Entropy Label included, as a :class:`~pcapkit.const.mpls.label.Label`
member, and one from 16 on as an :class:`int`, as no registry names it. The data
of a Format C or D entry, split by its S bit, is read as one :class:`int`, of 20
and 30 bits, as :rfc:`9994#section-13.2.1` counts them.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.link.mpls.protocol.MPLS
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __proto__
      :no-value:
   .. autoattribute:: __proto_bits__
   .. autoattribute:: __proto_key__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: protocol

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_label
   .. automethod:: _read_action
   .. automethod:: _make_action
   .. automethod:: _next_slot
   .. automethod:: _read_bottom

.. _mimic-mode-mpls:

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
   * - MPLS, a Router Alert or Extension Label at the bottom of the stack, a
       label 0 to 15 right after an Extension Label, an Implicit NULL Label
       anywhere in it, an Entropy Label Indicator at its bottom, an Entropy
       Label of 0 to 15 or with its TTL set, and a Generic Associated Channel
       Label more than once in it or with a TTL of 0, :meth:`MPLS.read
       <pcapkit.protocols.link.mpls.protocol.MPLS.read>`
     - unset
     - each warns on a parse and reads on, rebuilds byte-exactly, and is
       refused on a fresh construction, as :rfc:`3032#section-2.1`,
       :rfc:`7274#section-3.1`, :rfc:`9017#section-4`, :rfc:`6790#section-3`,
       :rfc:`6790#section-4.2`, :rfc:`5586#section-4.2`,
       :rfc:`5586#section-4.2.1.1` and :rfc:`5586#section-4.2.1.2` rule out all
       but the Implicit NULL Label, which never appears in the encapsulation, as
       an LSR pops the stack rather than swap one in (:rfc:`3032#section-2.1`)
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_mpls`` checks none and
       reads the entry after an Extension Label or an Entropy Label Indicator as
       any other; but one on an entry whose label bits read 13 with its S bit
       clear, as an extended label, an Entropy Label or a Generic Associated
       Channel Label above the bottom of the stack may, is as unset, and so is a
       Generic Associated Channel Label more than once in the stack, as one of
       them is always above its bottom, as ``dissect_mpls`` flags label 13
       there as an invalid label (:file:`dissectors/packet-mpls.c`)
   * -
     - ``dpkt``
     - each is read and built silently, as ``Ethernet._unpack_data``, DPKT's
       only reader of a stack, takes each entry as an ``MPLSlabel`` and checks
       none (:file:`dpkt/ethernet.py`)
   * -
     - ``scapy``
     - each is read and built silently, as Scapy 2.8.0's ``MPLS`` reads each
       entry as a layer of its own and checks none
       (:file:`scapy/contrib/mpls.py`)
   * - MPLS, the payload under a label at the bottom of the stack other than an
       IPv4 or IPv6 Explicit NULL Label, or under an Entropy Label or an entry
       of a network action sub-stack there, :meth:`MPLS.read
       <pcapkit.protocols.link.mpls.protocol.MPLS.read>`
     - unset
     - kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, unless
       :func:`~pcapkit.foundation.registry.protocols.link.register_mpls` binds
       the label, as only the label's binding names the payload's protocol
       (:rfc:`3032#section-2.2`); under an Entropy Label or an entry of a
       sub-stack whatever is bound, as an Entropy Label is not signalled
       (:rfc:`6790#section-3`) and a sub-stack entry holds no label
       (:rfc:`9994#section-4`)
   * -
     - ``wireshark``
     - as unset, though ``dissect_mpls`` reads the payload under a label bound
       to no dissector, as 0 and 2 are not, by its heuristic dissectors and then
       by its first nibble, which :mod:`pcapkit` does not follow, as no octet of
       the payload names its protocol (:issue:`3013`); and the payload under a
       Generic Associated Channel Label as an Associated Channel Header
       (:rfc:`5586#section-2.1`), which :mod:`pcapkit` keeps as octets, having
       no class of the header (:file:`dissectors/packet-mpls.c`)
   * -
     - ``dpkt``
     - as unset, though ``Ethernet._unpack_data`` reads IPv4 off a first octet
       ``0x45``, IPv6 off a first nibble 6, Ethernet, past a control word
       opening ``00 00``, off any other where 14 octets or more follow the
       stack, and further entries off any other where fewer do, as
       ``Ethernet.__init__`` runs it again, or raises, whatever the label, and
       reads 24 entries at most, which :mod:`pcapkit` does not follow, as no
       octet of the payload names its protocol and only the S bit ends the
       stack (:issue:`3013`, :file:`dpkt/ethernet.py`)
   * -
     - ``scapy``
     - as unset, though Scapy 2.8.0's ``MPLS.guess_payload_class`` reads IPv4,
       BIER and IPv6 off a first nibble 4, 5 and 6, a control word off
       ``00 00``, and Ethernet off any other, which :mod:`pcapkit` does not
       follow, as no octet of the payload names its protocol (:issue:`3013`,
       :file:`scapy/contrib/mpls.py`)
   * - MPLS, a Generic Associated Channel Label above the bottom of the stack,
       :meth:`MPLS.read <pcapkit.protocols.link.mpls.protocol.MPLS.read>`
     - unset
     - read and built silently, as :rfc:`6423#section-3` drops the rule of
       :rfc:`5586#section-4.2` keeping it at the bottom
   * -
     - ``wireshark``
     - warned of on a parse, a rebuild and a construction, and built, as
       ``dissect_mpls`` flags it as an invalid label, though its RFC allows it
       (:pr:`3359`, :file:`dissectors/packet-mpls.c`)
   * -
     - ``dpkt``
     - as unset, as ``Ethernet._unpack_data`` checks no entry
       (:file:`dpkt/ethernet.py`)
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0's ``MPLS`` checks no entry
       (:file:`scapy/contrib/mpls.py`)
   * - MPLS, a network action sub-stack: its entries after the first, the stack
       ending inside it, a Format B entry with its R bit set, a Format B or C
       entry of opcode 0 or with a NAL past the sub-stack's end, a Format D
       entry with its most significant bit clear, and a sub-stack of
       ingress-to-egress scope before one of hop-by-hop or select scope, each
       holding an opcode other than 2,
       :meth:`MPLS.read <pcapkit.protocols.link.mpls.protocol.MPLS.read>`
     - unset
     - each entry is read as its format's data model, as
       :rfc:`9994#section-4` lays them out, the sub-stack as long as its Format
       B entry's NASL counts and the Format D entries after an opcode as many
       as its NAL counts (:rfc:`9994#section-5`); each rule warns on a parse
       and reads on, rebuilds byte-exactly, and is refused on a fresh
       construction, as :rfc:`9994#section-4.1` to :rfc:`9994#section-4.4`,
       :rfc:`9994#section-5`, :rfc:`9994#section-5.3` and
       :rfc:`9994#section-6.1` rule them out; a sub-stack whose every opcode
       is the No-Operation Opcode 2 has no scope to order, as
       :rfc:`9994#section-6.3` ignores its scope
   * -
     - ``wireshark``
     - each entry is read as unset, though ``dissect_mpls`` reads it as a label
       stack entry, which :mod:`pcapkit` does not follow, as
       :rfc:`9994#section-4` lays it out otherwise; each rule is read and built
       silently, as ``dissect_mpls`` checks none, but one on an entry whose
       label bits read 13 with its S bit clear, as those of a Format B entry of
       opcode 0 and data 13 do, is as unset, as for the value rules
       (:file:`dissectors/packet-mpls.c`)
   * -
     - ``dpkt``
     - each entry is read as unset, though ``Ethernet._unpack_data`` reads it as
       an ``MPLSlabel``, which :mod:`pcapkit` does not follow, as
       :rfc:`9994#section-4` lays it out otherwise; each rule is read and built
       silently, as it checks none (:file:`dpkt/ethernet.py`)
   * -
     - ``scapy``
     - each entry is read as unset, though Scapy 2.8.0's ``MPLS`` reads it as a
       label stack entry, which :mod:`pcapkit` does not follow, as
       :rfc:`9994#section-4` lays it out otherwise; each rule is read and built
       silently, as it checks none (:file:`scapy/contrib/mpls.py`)
   * - MPLS, LinkType 219, IP protocol 137 and UDP destination port 6635,
       :attr:`Frame.__proto__
       <pcapkit.protocols.misc.pcap.frame.protocol.Frame.__proto__>`,
       :attr:`PCAPNG.__proto__
       <pcapkit.protocols.misc.pcapng.protocol.PCAPNG.__proto__>`,
       :attr:`Internet.__proto__
       <pcapkit.protocols.internet.internet.Internet.__proto__>` and
       :attr:`UDP.__dstport__
       <pcapkit.protocols.transport.udp.protocol.UDP.__dstport__>`
     - unset
     - each is read as MPLS, as the tcpdump.org link-layer header types
       registry, :rfc:`4023#section-3` and :rfc:`5332#section-7`, and
       :rfc:`7510#section-3` assign them, a datagram to port 6635 whatever its
       source port, which carries entropy, though not one from it, as
       :ref:`UDP's <mimic-mode-udp>` rows have it
   * -
     - ``wireshark``
     - as unset, but a datagram from port 6635 too, as
       ``proto_reg_handoff_mpls`` binds IP protocol 137 and UDP port 6635,
       which Wireshark 5.0.1 reads on either side; and it refuses a capture of
       LinkType 219, as a network type it does not support, which
       :mod:`pcapkit` does not follow, as the registry assigns that type to
       MPLS (:file:`dissectors/packet-mpls.c`)
   * -
     - ``dpkt``
     - as unset, though DPKT reads a stack after EtherType ``0x8847`` and
       ``0x8848`` alone, keeping the payload of each of these as octets, which
       :mod:`pcapkit` does not follow, as the registry and the RFCs assign them
       to MPLS (:file:`dpkt/ethernet.py`, :file:`dpkt/ip.py`,
       :file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, as Scapy 2.8.0 binds ``MPLS`` to IP protocol 137, IPv6 Next
       Header 137 and UDP destination port 6635 alone; but it reads a capture
       of LinkType 219 as octets, and hands a datagram to port 6635 to a layer
       it bound first to the source port, as UDP's ``scapy`` row has it, which
       :mod:`pcapkit` does not follow, as the registry assigns LinkType 219 to
       MPLS and Scapy's binding order is its import order
       (:file:`scapy/contrib/mpls.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.link.mpls.schema

.. autoclass:: pcapkit.protocols.link.mpls.schema.MPLS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.mpls.schema.LabelEntry
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.link.mpls.schema.EntryType
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.link.mpls.schema.label_stack_extent

Data Models
-----------

.. module:: pcapkit.protocols.link.mpls.data

.. autoclass:: pcapkit.protocols.link.mpls.data.MPLS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.mpls.data.LabelEntry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.mpls.data.InitialOpcode
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.mpls.data.SubsequentOpcode
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.mpls.data.AdditionalData
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.link.mpls.const

:mod:`pcapkit.protocols.link.mpls.const` holds the engines' verdicts on a label stack
breaking a rule (:ref:`mimic-mode-mpls`).

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.link.mpls.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.link.mpls.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Multiprotocol_Label_Switching
