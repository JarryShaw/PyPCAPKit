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
           PPP.__proto__, for IPv4, IPX, IPv6 or EAP, else Raw.
       }

       P["ppp.protocol"] --> C{"a ControlPacket layout<br/>registered for it?"}
       C -->|yes| CP["ppp.control_packet<br/>the rest kept Raw"]
       C -->|no| M{"Multi-Link, 0x003D?"}
       M -->|yes| MH["ppp.multilink, in<br/>PPPContext's format"]
       MH --> W{"B and E set, and no<br/>0xFF 0x03 next?"}
       W -->|yes| IN["the packet, as PPP"]
       W -->|no| RAW["Raw"]
       M -->|no| NL["PPP.__proto__: IPv4, IPX,<br/>IPv6, EAP; else Raw"]

The control packets are read as ``ppp.control_packet``:

* LCP, IPCP, IPv6CP, PAP and CHAP at header level, their Code, Identifier and
  Length;
* ECP and its individual-link form (:rfc:`1968#section-2`), CCP and its
  individual-link form (:rfc:`1962#section-2`), MPLSCP (:rfc:`3032#section-4.2`)
  and BACP (:rfc:`2125#section-3`) in LCP's packet format (:rfc:`1661#section-5`):
  a Configure packet's Configuration Options are typed by the protocol's own
  registry, MPLSCP's, which defines none (:rfc:`3032#section-4.4`), by number, and
  any other Code's data kept as octets;
* BAP datagrams, with their Response Code and BAP Datagram Options
  (:rfc:`2125#section-5.5`);
* Link-Quality-Reports, whose fields fill 48 octets and have no Length
  (:rfc:`1989#section-2.6`).

The data of an option is kept as octets. An option Length its specification does
not allow is warned of and read on, and refused on construction (:issue:`3885`),
but in a Configure-Reject, which echoes the options it rejects unmodified
(:rfc:`1661#section-5.4`), and as :ref:`mimic-mode-ppp` has it. A packet whose
Length is below its fixed fields, which it counts, is read with empty data and
warned of, and refused on construction (:issue:`3235`). LCP discards such a
packet (:rfc:`1661#section-5`), as the protocols sharing its format do, and PAP,
CHAP and BAP count the same fields (:rfc:`1334#section-2.2`,
:rfc:`1994#section-4`). An option Length below its Type and Length fields,
options overrunning their packet's Length, a BAP Type :rfc:`2125` does not
define and a Response datagram short of its Response Code are refused, as
nothing more can be read.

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

   .. automethod:: _make_data
   .. automethod:: _lookup_control
   .. automethod:: _read_multilink
   .. automethod:: _make_multilink
   .. automethod:: _read_control_header
   .. automethod:: _read_control_ecp
   .. automethod:: _read_control_ccp
   .. automethod:: _read_control_mplscp
   .. automethod:: _read_control_lqr
   .. automethod:: _read_control_bacp
   .. automethod:: _read_control_bap
   .. automethod:: _make_control_header
   .. automethod:: _make_control_ecp
   .. automethod:: _make_control_ccp
   .. automethod:: _make_control_mplscp
   .. automethod:: _make_control_lqr
   .. automethod:: _make_control_bacp
   .. automethod:: _make_control_bap
   .. automethod:: _read_lcp_format
   .. automethod:: _make_lcp_format
   .. automethod:: _read_options
   .. automethod:: _make_options
   .. automethod:: _check_control_length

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
       BAP's No-Phone-Number-Needed other than 2, and Link-Discriminator and
       Call-Status other than 4 (:rfc:`2125#section-6`). In a Configure-Reject,
       which echoes the options it rejects unmodified (:rfc:`1661#section-5.4`),
       such a Length is read and built silently. In a capture cut short, an
       option is checked where its Length octet is captured, as one the cut
       leaves out reads 0
   * -
     - ``wireshark``
     - as unset, as ``dissect_ccp``, ``dissect_bacp`` and ``dissect_bap`` flag
       each such Length and read on, but a Stac LZS option above 5, which
       ``dissect_ccp_stac_opt`` reads unflagged, as Ascend's at 6, is read and
       built silently, and a Length Wireshark flags in a Configure-Reject is
       warned of on a parse, a rebuild and a construction, and built, as the
       Reject echoes it. ECP and the individual-link ECP and CCP have no
       dissector, and are as unset (:file:`dissectors/packet-ppp.c`)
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
       of the individual-link ECP, CCP and its individual-link form, BACP and
       BAP to ``PPP`` (:file:`scapy/layers/ppp.py`)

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

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Point-to-Point_Protocol
