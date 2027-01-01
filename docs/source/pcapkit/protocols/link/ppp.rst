PPP - Point-to-Point Protocol
=============================

.. module:: pcapkit.protocols.link.ppp
.. module:: pcapkit.protocols.link.ppp.protocol

:mod:`pcapkit.protocols.link.ppp.protocol` contains
:class:`~pcapkit.protocols.link.ppp.protocol.PPP`,
which implements the extractor for the Point-to-Point Protocol
(PPP) [*]_ frame of :rfc:`1661`, in the HDLC-like framing of
:rfc:`1662`, and :class:`~pcapkit.protocols.link.ppp.protocol.PPPContext`,
which names the Multilink header format of :rfc:`1990`. The frame's structure
is:

.. table::

   ====== ===== ================ =========================================
   Octets Bits  Name             Description
   ====== ===== ================ =========================================
   0          0 ``ppp.address``  Address (``0xFF``, optional)
   ------ ----- ---------------- -----------------------------------------
   1          8 ``ppp.control``  Control (``0x03``, optional)
   ------ ----- ---------------- -----------------------------------------
   2         16 ``ppp.protocol`` Protocol (one octet when compressed)
   ====== ===== ================ =========================================

The Address and Control fields are read where the frame opens with ``0xFF 0x03``,
and the Protocol field is one octet where its first octet is odd. The protocol
number then decides what follows:

.. mermaid::

   flowchart TD
       accTitle: PPP Protocol Dispatch
       accDescr {
           Flowchart: a ppp.protocol with a ControlPacket layout registered for it gives
           ppp.control_packet, the rest kept Raw. Multi-Link, 0x003D, gives
           ppp.multilink in PPPContext's format, and the packet as PPP where B and E are
           set and no 0xFF 0x03 is next, else Raw, and any other protocol goes to
           PPP.__proto__, for IPv4, IPX, IPv6, MPLS, EAP, T2 or CDP, else Raw.
       }

       P["ppp.protocol"] --> C{"a ControlPacket layout<br/>registered for it?"}
       C -->|yes| CP["ppp.control_packet<br/>the rest kept Raw"]
       C -->|no| M{"Multi-Link, 0x003D?"}
       M -->|yes| MH["ppp.multilink, in<br/>PPPContext's format"]
       MH --> W{"B and E set, and no<br/>0xFF 0x03 next?"}
       W -->|yes| IN["the packet, as PPP"]
       W -->|no| RAW["Raw"]
       M -->|no| NL["PPP.__proto__: IPv4, IPX,<br/>IPv6, MPLS, EAP, T2, CDP;<br/>else Raw"]

The control packets are read as ``ppp.control_packet``:

* LCP, IPCP, IPv6CP, PAP, VSAP (:rfc:`3772#section-4.2`) and CHAP at header
  level, their Code, Identifier and Length;
* OSINLCP (:rfc:`1377#section-2`), XNSCP (:rfc:`1764#section-2`), DNCP
  (:rfc:`1762#section-3`), ATCP (:rfc:`1378#section-2`), IPXCP
  (:rfc:`1552#section-2`), BCP (:rfc:`3518#section-4`), BVCP (:rfc:`1763#section-2`),
  NBFCP (:rfc:`2097#section-2`), SDCP (:rfc:`1963#section-3`), SNACP over LLC 802.2
  and without it (:rfc:`2043#section-2`), ECP and its individual-link form
  (:rfc:`1968#section-2`), PPPMuxCP (:rfc:`3153#section-2`), TNCP
  (:rfc:`6361#section-2.1`), CCP and its individual-link form (:rfc:`1962#section-2`),
  MPLSCP (:rfc:`3032#section-4.2`) and BACP (:rfc:`2125#section-3`) in LCP's packet
  format (:rfc:`1661#section-5`): a Configure packet's Configuration Options are
  typed by the protocol's own registry, or by number for XNSCP, DNCP, SNACP and
  MPLSCP (:rfc:`3032#section-4.4`), which define none, and any other Code's data
  kept as octets;
* VSNCP packets in that format after the vendor's OUI (:rfc:`3772#section-2.1`),
  their options typed by number, as the vendor defines them;
* CBCP packets ([MS-CBCP] [*]_ section 2.2.4), the Callback Configuration Options of
  the Codes it defines typed by :class:`~pcapkit.const.ppp.cbcp_option.CBCPOption`,
  and any other Code's data kept as octets;
* BAP datagrams, with their Response Code and BAP Datagram Options
  (:rfc:`2125#section-5.5`);
* Link-Quality-Reports, whose fields fill 48 octets and have no Length
  (:rfc:`1989#section-2.6`).

The data of an option is kept as octets. An option Length its specification does
not allow is warned of and read on, and refused on construction (:issue:`3885`),
but in a Configure-Reject, which echoes the options it rejects unmodified
(:rfc:`1661#section-5.4`), and as :ref:`mimic-mode-ppp` has it. A packet whose
Length is below its fixed fields, which it counts, is read with empty data and
warned of, and refused on construction (:issue:`3235`), but as :ref:`mimic-mode-ppp`
has it. LCP discards such a packet (:rfc:`1661#section-5`), as the protocols sharing
its format do, and PAP, VSAP, CHAP and BAP count the same fields
(:rfc:`1334#section-2.2`, :rfc:`3772#section-4.2`, :rfc:`1994#section-4`). An option
Length below its Type and Length fields, options overrunning their packet's Length,
a BAP Type :rfc:`2125` does not define, a Response datagram short of its Response
Code and a VSNCP packet short of its OUI are refused, as nothing more can be read.
A CBCP Code other than those [MS-CBCP] defines is read and warned of, and refused
on construction, but as :ref:`mimic-mode-ppp` has it.

A Multilink fragment's header (:rfc:`1990#section-3`) is in the long sequence
number format, or in the short one LCP negotiated, which the fragment does not
say. :class:`~pcapkit.protocols.link.ppp.protocol.PPPContext` names it, for every
bundle of a parse, through :mod:`pcapkit.corekit.context`; without one, the long
format is read:

.. code-block:: python

   from pcapkit.protocols.link.ppp.protocol import PPPContext

   extraction = pcapkit.extract('mp.pcap', context=PPPContext(short_sequence=True))

A fragment both beginning and ending its packet holds the whole of it, PPP
without the Address and Control fields, which is read as the next layer. Any
other fragment is kept raw, as no fragment is reassembled.

.. versionadded:: 1.7.0

.. versionchanged:: 1.12.0

   ECP, CCP, MPLSCP, BACP, BAP and Link-Quality-Report packets, Multilink
   fragments, IPX and EAP are read (:issue:`2978`).

.. versionchanged:: 1.13.0

   OSINLCP, XNSCP, DNCP, ATCP, IPXCP, BCP, BVCP, NBFCP, SDCP, SNACP, PPPMuxCP,
   VSNCP, TNCP, VSAP, CBCP and CDP packets, and the T2 PDUs of NTCITS IPI, are read
   (:issue:`3546`). Under
   ``PCAPKIT_MIMIC=wireshark``, an OSINLCP, BCP, PPPMuxCP or CBCP option Length
   Wireshark flags is warned of, as are those of CCP's types 25 and 27 and
   BAP's Link-Type and Phone-Delta (:issue:`3874`), and VSNCP's
   (:issue:`3928`). An OSINLCP, ATCP, IPXCP, BCP, BVCP, NBFCP, SDCP or PPPMuxCP
   option Length its specification does not allow is warned of, and refused on
   construction (:issue:`3904`), as are BAP's Link-Type and Phone-Delta below 4,
   NBFCP's Name-Projection other than 2 plus 17 per NetBIOS name
   (:issue:`3929`), and a CBCP option Length [MS-CBCP] does not allow, with no
   engine set (:issue:`3962`). Under ``PCAPKIT_MIMIC=wireshark``, CBCP's
   User-Specified Number, Pre-Specified Number and List of Numbers at 4 are
   refused, and its List of Numbers below 4 is built with a warning
   (:issue:`3966`), and a User-Specified Number or List of Numbers whose
   Address has no terminating zero within it is refused (:issue:`3972`). With
   no engine set, a User-Specified Number whose Callback Address [MS-CBCP] does
   not allow is warned of, and refused on construction (:issue:`3972`), an
   Address not ASCII included (:issue:`3983`).

.. autoclass:: pcapkit.protocols.link.ppp.protocol.PPP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __proto__
      :no-value:
   .. autoattribute:: __proto_key__
      :no-value:
   .. autoattribute:: __control__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: protocol

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register
   .. automethod:: register_control
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _lookup_control
   .. automethod:: _read_multilink
   .. automethod:: _make_multilink
   .. automethod:: _read_control_header
   .. automethod:: _read_control_osinlcp
   .. automethod:: _read_control_xnscp
   .. automethod:: _read_control_dncp
   .. automethod:: _read_control_atcp
   .. automethod:: _read_control_ipxcp
   .. automethod:: _read_control_bcp
   .. automethod:: _read_control_bvcp
   .. automethod:: _read_control_nbfcp
   .. automethod:: _read_control_sdcp
   .. automethod:: _read_control_snacp
   .. automethod:: _read_control_ecp
   .. automethod:: _read_control_pppmuxcp
   .. automethod:: _read_control_vsncp
   .. automethod:: _read_control_tncp
   .. automethod:: _read_control_ccp
   .. automethod:: _read_control_mplscp
   .. automethod:: _read_control_lqr
   .. automethod:: _read_control_cbcp
   .. automethod:: _read_control_bacp
   .. automethod:: _read_control_bap
   .. automethod:: _make_control_header
   .. automethod:: _make_control_osinlcp
   .. automethod:: _make_control_xnscp
   .. automethod:: _make_control_dncp
   .. automethod:: _make_control_atcp
   .. automethod:: _make_control_ipxcp
   .. automethod:: _make_control_bcp
   .. automethod:: _make_control_bvcp
   .. automethod:: _make_control_nbfcp
   .. automethod:: _make_control_sdcp
   .. automethod:: _make_control_snacp
   .. automethod:: _make_control_ecp
   .. automethod:: _make_control_pppmuxcp
   .. automethod:: _make_control_vsncp
   .. automethod:: _make_control_tncp
   .. automethod:: _make_control_ccp
   .. automethod:: _make_control_mplscp
   .. automethod:: _make_control_lqr
   .. automethod:: _make_control_cbcp
   .. automethod:: _make_control_bacp
   .. automethod:: _make_control_bap
   .. automethod:: _read_lcp_format
   .. automethod:: _make_lcp_format
   .. automethod:: _read_options
   .. automethod:: _cbcp_address_runs_past
   .. automethod:: _check_callback_address
   .. automethod:: _make_options
   .. automethod:: _check_control_length
   .. automethod:: _make_data

.. autoclass:: pcapkit.protocols.link.ppp.protocol.PPPContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: short_sequence

   .. rubric:: Methods

   .. automethod:: protocol

.. _mimic-mode-ppp:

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
   * - PPP, a Multilink header's reserved bits, :meth:`PPP.read
       <pcapkit.protocols.link.ppp.protocol.PPP.read>`
     - unset
     - other than zero, they are warned of on a parse and read on, rebuilt
       byte-exactly, and refused on a fresh construction, as
       :rfc:`1990#section-3` has them zero
   * -
     - ``wireshark``
     - read and built silently, as ``dissect_mp`` reads the six bits as the
       :rfc:`2686` Class and two reserved bits, flagging neither
       (:file:`dissectors/packet-ppp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``PPP`` dissects IPv4 and IPv6 alone
       (:file:`dpkt/ppp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy 2.8.0 binds nothing to ``PPP`` at ``0x003D``
       (:file:`scapy/layers/ppp.py`)
   * - PPP, a control packet's Length below its fixed fields, :meth:`PPP.read
       <pcapkit.protocols.link.ppp.protocol.PPP.read>`
     - unset
     - it is read with empty data and warned of, rebuilt byte-exactly, and
       refused on a fresh construction, as LCP discards such a packet
       (:rfc:`1661#section-5`) and the other control protocols count the same
       fields; a BAP Response is refused below a Length of 5, as short of its
       Response Code, and a VSNCP packet below 7, as short of its OUI, each
       warned of only below 4
   * -
     - ``wireshark``
     - read and built silently for LCP, IPCP, IPv6CP, OSINLCP, BCP,
       PPPMuxCP, CCP, MPLSCP, CBCP, BACP, BAP and PAP, as ``dissect_cp``,
       ``dissect_bap`` and ``dissect_pap`` read the Length unflagged, but a BAP
       Response and a VSNCP packet, whose Length ``dissect_vsncp`` reads
       unflagged too, are refused, as under every value; as unset for CHAP,
       whose Length ``dissect_chap`` labels ``invalid, must be >= 4``, and for
       XNSCP, DNCP, ATCP, IPXCP, BVCP, NBFCP, SDCP, SNACP, ECP, TNCP, VSAP and
       the individual-link forms of ECP and CCP, which Wireshark does not
       dissect. Where the Length leaves out a field, Wireshark reads it from
       the octets past the Length: ``dissect_cp`` those of Codes 0 and 8 to 13,
       such as an Echo-Request's Magic-Number, ``dissect_bap`` a Response's
       Response Code, ``dissect_vsncp`` the OUI, and ``dissect_pap`` any of
       PAP's, such as an Authenticate-Ack's Msg-Length. :mod:`pcapkit` does not
       follow, as those octets are padding, ignored on reception
       (:rfc:`1661#section-5`, :rfc:`1334#section-2.2`,
       :rfc:`2125#section-5.5`, :rfc:`3772#section-2.1`), and keeps them as
       ``Raw``, but refuses a BAP Response short of its Response Code and a
       VSNCP packet short of its OUI (:file:`dissectors/packet-ppp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``PPP`` dissects IPv4 and IPv6 alone
       (:file:`dpkt/ppp.py`)
   * -
     - ``scapy``
     - read and built silently for LCP, IPCP, ECP, PAP and CHAP, which Scapy
       2.8.0 binds to ``PPP`` and reads unflagged, but with empty data, as the
       Length counts none, where Scapy's bounds from it go negative and read in
       the octets past the packet, which :rfc:`1661#section-5` treats as
       padding; as unset for the rest, which it does not bind
       (:file:`scapy/layers/ppp.py`)
   * - PPP, an option Length its specification does not allow,
       :meth:`PPP._read_options
       <pcapkit.protocols.link.ppp.protocol.PPP._read_options>`
     - unset
     - warned of on a parse and read on, its data kept as octets, rebuilt
       byte-exactly, and refused on a fresh construction, as
       :rfc:`1661#section-6` has a receiver Configure-Nak it: ECP's and CCP's
       OUI below 6 (:rfc:`1968#section-4.1`, :rfc:`1962#section-4.1`); ECP's
       DESE, 3DESE and DESE-bis other than 10 (:rfc:`1969#section-4`,
       :rfc:`2420#section-2`, :rfc:`2419#section-4`); CCP's Stac LZS other
       than 5 (:rfc:`1974#section-4`), Microsoft PPC and LZS-DCP other than 6
       (:rfc:`2118#section-2`, :rfc:`1967#section-4`), Gandalf FZA below 3
       (:rfc:`1993#section-3`), BSD Compress other than 3
       (:rfc:`1977#section-3`), MVRCA other than 4 (:rfc:`1975`) and Deflate
       other than 4 (:rfc:`1979#section-3`, as verified erratum 527 corrects
       its 3); BACP's Favored-Peer other than 6 (:rfc:`2125#section-4.1`); and
       BAP's Link-Type at 2 or 3, short of its two-octet Link Speed, Phone-Delta
       below 4, short of the Unique-Digits Sub-Option it requires,
       No-Phone-Number-Needed other than 2, and Link-Discriminator and
       Call-Status other than 4 (:rfc:`2125#section-6`); the Vendor-Specific
       option of OSINLCP, ATCP, IPXCP, BCP, BVCP, NBFCP, SDCP and PPPMuxCP
       below 6 (:rfc:`2153#section-2.1`); OSINLCP's Align-NPDU other than 3
       (:rfc:`1377#section-3.1`); ATCP's AppleTalk-Address and
       Default-Router-Address other than 6, Routing-Protocol and
       AT-Compression-Protocol below 4, Server-information below 8 and
       Zone-Information below 3 (:rfc:`1378#section-3`); IPXCP's
       IPX-Network-Number other than 6, IPX-Node-Number other than 8,
       IPX-Compression-Protocol and IPX-Routing-Protocol below 4,
       IPX-Router-Name below 3 and IPX-Configuration-Complete other than 2
       (:rfc:`1552#section-3`); BCP's Bridge-Identification and
       Line-Identification other than 4, MAC-Support, Tinygram-Compression and
       IEEE-802-Tagged-Frame other than 3, MAC-Address other than 8, and
       Management-Inline and Bridge-Control-Packet-Indicator other than 2
       (:rfc:`3518#section-5`), which lists LAN-Identification as obsoleted
       and gives it no Length, so that it is unchecked; BVCP's options other
       than 2 (:rfc:`1763#section-3`); NBFCP's Name-Projection other than 2
       plus 17 per NetBIOS name, of which it may carry none, Peer-Information
       below 8, Multicast-Filtering other than 5 and IEEE-MAC-Address-Required
       other than 2 (:rfc:`2097#section-3`); SDCP's Packet-Format, Header-Type,
       Length-Field-Present, Multi-Port and Allow-Odd-Frames other than 3,
       Transport-Mode and FCS-Type other than 4, Maximum-Frame-Size other than
       7 and Flow-Expiration-Time other than 5 (:rfc:`1963#section-4`);
       PPPMuxCP's Default-PID other than 4 (:rfc:`3153#section-2`); and CBCP's
       No Callback other than 2, User-Specified Number below 5, short of its
       Callback Delay, Address Type and an Address's terminating zero, and
       Pre-Specified Number other than 2 or 3, its Callback Delay optional
       ([MS-CBCP] sections 2.2.3, 2.2.4.1 and 2.2.4.2), which gives List of
       Numbers no Length, so that it is unchecked. In a Configure-Reject,
       which echoes the options it rejects unmodified (:rfc:`1661#section-5.4`),
       such a Length is read and built silently. In a capture cut short, an
       option is checked where its Length octet is captured, as one the cut
       leaves out reads 0
   * -
     - ``wireshark``
     - as unset, as ``dissect_osinlcp``, ``dissect_bcp_ncp``,
       ``dissect_pppmuxcp``, ``dissect_ccp``, ``dissect_bacp`` and
       ``dissect_bap`` flag each such Length and read on, as ``dissect_cbcp``
       does CBCP's User-Specified Number below 4 and Pre-Specified Number above
       4, but a Stac LZS option above 5, which ``dissect_ccp_stac_opt`` reads
       unflagged, as Ascend's at 6, is read and built silently, and a Length
       Wireshark flags in a Configure-Reject is warned of on a parse, a rebuild
       and a construction, and built, as the Reject echoes it. The Lengths
       Wireshark flags beyond those are warned of on a parse and a rebuild, and
       refused on a fresh construction: BCP's Management-Inline and
       Bridge-Control-Packet-Indicator other than 2 or 3, checked against
       Wireshark's 3. A Length the option's specification gives, or that none
       constrains, is built and warned of on a construction too:
       Management-Inline and Bridge-Control-Packet-Indicator at 2
       (:rfc:`3518#section-5.8`, :rfc:`3518#section-5.9`); BCP's
       LAN-Identification other than 3, which :rfc:`1638#section-5.5` gives and
       :rfc:`3518` does not, listing the option as obsoleted; CBCP's
       Pre-Specified Number at 2 or 3, checked against Wireshark's 4, and its
       List of Numbers below 4, which [MS-CBCP] gives no Length; BAP's
       Link-Type at 4 or above 5, as a receiver sets the Link Type bits it is
       not sent to 0 and ignores any past those defined
       (:rfc:`2125#section-6.1`); CCP's type 25 other than 3 and type 27,
       V.44/LZJH, below 4, which no specification constrains: IANA leaves type
       25 unassigned, :rfc:`1976#section-3` giving its Length of 3 to an LCP
       option, and V.44/LZJH has only an expired Internet-Draft; and the VSNCP
       options below, which ``dissect_vsncp`` checks, whatever the OUI, as
       3GPP2's, and :rfc:`3772#section-2` leaves to the vendor:

       * PDN Identifier (1), PDN Type (3), Attach Type (7) and Address
         Allocation Cause (9) other than 3;
       * PDN Address (4) and Error Code (6) below 3;
       * IPv4 Default Router Address (8) other than 6;
       * IPv6 HSGW Link Local Address IID (11) other than 10.

       The Vendor-Specific option of OSINLCP, BCP and PPPMuxCP, BCP's
       Management-Inline and Bridge-Control-Packet-Indicator at 3, and CBCP's
       No Callback at any Length are read and built silently, as Wireshark
       reads them unflagged. CBCP's User-Specified Number, Pre-Specified Number
       and List of Numbers at 4 pass ``dissect_cbcp``'s Length checks, but its
       reading of the Callback Address runs past them and throws, so they are
       refused on a parse and a construction, and warned of on a rebuild, as
       too short to read, where tshark reports the packet malformed.
       Where ``dissect_vsncp`` reads a Terminate-Request's or Terminate-Ack's
       data as options too, :mod:`pcapkit` keeps it as octets, as that data is
       uninterpreted (:rfc:`1661#section-5.5`). ATCP, IPXCP, BVCP, NBFCP,
       SDCP, ECP and the individual-link ECP and CCP have no dissector, and
       are as unset; and LCP, IPCP and IPv6CP have no options read
       (:file:`dissectors/packet-ppp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``PPP`` dissects IPv4 and IPv6 alone
       (:file:`dpkt/ppp.py`)
   * -
     - ``scapy``
     - read and built silently in ECP, as ``PPP_ECP_Option`` and
       ``PPP_ECP_Option_OUI`` check no Length, an OUI option below 6 read by
       its Length where Scapy misreads past it, as third-party engines are best
       effort (:issue:`1687`); as unset otherwise, since Scapy 2.8.0 binds none
       of OSINLCP, ATCP, IPXCP, BCP, BVCP, NBFCP, SDCP, PPPMuxCP, the
       individual-link ECP, CCP and its individual-link form, CBCP, BACP and
       BAP to ``PPP`` (:file:`scapy/layers/ppp.py`)
   * - PPP, a CBCP Code other than 1 to 3,
       :meth:`PPP._read_control_cbcp
       <pcapkit.protocols.link.ppp.protocol.PPP._read_control_cbcp>`
     - unset
     - it is warned of on a parse and read on, its data kept as octets,
       rebuilt byte-exactly, and refused on a fresh construction, as
       [MS-CBCP] defines Codes 1 to 3 alone (section 2.2.4) and a receiver
       drops any other (sections 3.1.5.1 and 3.2.5.1)
   * -
     - ``wireshark``
     - read and built silently, as ``dissect_cbcp`` reads every Code through
       ``dissect_cp``, unflagged. :mod:`pcapkit` keeps the data as octets where
       ``dissect_cp`` reads Code 4's as options, as for a Configure-Reject, and
       those of Codes 0 and 8 to 13 as LCP's fields, as CBCP gives those Codes
       no layout (:file:`dissectors/packet-ppp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``PPP`` dissects IPv4 and IPv6 alone
       (:file:`dpkt/ppp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy 2.8.0 binds nothing to ``PPP`` at ``0xC029``
       (:file:`scapy/layers/ppp.py`)
   * - PPP, a CBCP User-Specified Number or List of Numbers above a Length of
       4 an Address of which has no terminating zero within it,
       :meth:`PPP._read_options
       <pcapkit.protocols.link.ppp.protocol.PPP._read_options>`
     - unset
     - a User-Specified Number as the row below has it; a List of Numbers
       read and built silently, its data kept as octets, as [MS-CBCP] does not
       define it
   * -
     - ``wireshark``
     - refused on a parse and a construction, and warned of on a rebuild, as
       ``dissect_cbcp_callback_opt_common`` reads the Callback Delay, then each
       Address Type and its Address with ``tvb_strsize``, which throws where an
       Address has no zero before the option ends, a lone Address Type after a
       terminated Address included, and tshark reports the packet malformed.
       In a capture cut short, it is as unset, as the cut reads the octets it
       leaves out as zeros (:file:`dissectors/packet-ppp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``PPP`` dissects IPv4 and IPv6 alone
       (:file:`dpkt/ppp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy 2.8.0 binds nothing to ``PPP`` at ``0xC029``
       (:file:`scapy/layers/ppp.py`)
   * - PPP, a CBCP User-Specified Number above a Length of 4 whose Callback
       Address [MS-CBCP] does not allow,
       :meth:`PPP._check_callback_address
       <pcapkit.protocols.link.ppp.protocol.PPP._check_callback_address>`
     - unset
     - warned of on a parse and a rebuild, and refused on a construction, as
       [MS-CBCP] gives it one Address Type, of 0x01, then an ASCII Address
       whose first zero is the option's last octet (sections 2.2.2 and 2.2.3),
       and an empty Address in a Callback Request (section 2.2.4.1): an Address
       Type other than 0x01, an Address with no terminating zero, octets after
       it, an Address not ASCII (:issue:`3983`), and an Address not empty in a
       Callback Request. In a capture cut short, it is unchecked, as the cut
       reads the octets it leaves out as zeros
   * -
     - ``wireshark``
     - read and built silently, as ``dissect_cbcp_callback_opt_common`` reads
       any Address Type, any Address as ``ENC_ASCII``, which shows an octet
       above 0x7F as U+FFFD (:file:`charsets.c`), and each Address Type and
       Address after the first, unflagged, whatever the Code, but an Address
       it reads past, which the row above refuses
       (:file:`dissectors/packet-ppp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``PPP`` dissects IPv4 and IPv6 alone
       (:file:`dpkt/ppp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy 2.8.0 binds nothing to ``PPP`` at ``0xC029``
       (:file:`scapy/layers/ppp.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.link.ppp.schema

.. autoclass:: pcapkit.protocols.link.ppp.schema.PPP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.ControlPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.ControlHeader
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.LCPFormatPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.VSNCPPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.CBCPPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.BAPPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.LinkQualityReport
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.OptionListField
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.link.ppp.schema.ControlTest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.schema.MultilinkFields
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.link.ppp.schema.ppp_protocol_selector
.. autofunction:: pcapkit.protocols.link.ppp.schema.ppp_is_multilink
.. autofunction:: pcapkit.protocols.link.ppp.schema.ppp_is_control
.. autofunction:: pcapkit.protocols.link.ppp.schema.ppp_has_length
.. autofunction:: pcapkit.protocols.link.ppp.schema.ppp_control_selector

Data Models
-----------

.. module:: pcapkit.protocols.link.ppp.data

.. autoclass:: pcapkit.protocols.link.ppp.data.PPP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.data.MultilinkHeader
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.data.ControlPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.data.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.data.LCPFormatPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.data.VSNCPPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.data.CBCPPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.data.BAPPacket
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.link.ppp.data.LinkQualityReport
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.link.ppp.const

.. versionadded:: 1.12.0

.. autodata:: pcapkit.protocols.link.ppp.const.PPP_CONFIGURE_CODES

.. autodata:: pcapkit.protocols.link.ppp.const.PPP_BAP_RESPONSES

.. autodata:: pcapkit.protocols.link.ppp.const.PPP_LQR_LENGTH

.. autodata:: pcapkit.protocols.link.ppp.const.PPP_VSNCP_FIXED_LENGTH

.. autodata:: pcapkit.protocols.link.ppp.const.PPP_CBCP_CODES

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.link.ppp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.link.ppp.mimic.MIMIC_RULES
   :no-value:

.. autodata:: pcapkit.protocols.link.ppp.mimic.MIMIC_SHORT_LENGTH
   :no-value:

.. autodata:: pcapkit.protocols.link.ppp.mimic.MIMIC_OPTION_LENGTH
   :no-value:

.. autodata:: pcapkit.protocols.link.ppp.mimic.MIMIC_CBCP_ADDRESS
   :no-value:

.. autodata:: pcapkit.protocols.link.ppp.mimic.MIMIC_CBCP_CALLBACK_ADDRESS
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Point-to-Point_Protocol
.. [*] https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cbcp/dee5fb0a-c9a1-4a76-92cd-916b525e11bb
