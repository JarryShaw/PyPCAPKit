CDP - Cisco Discovery Protocol
==============================

.. module:: pcapkit.protocols.application.cdp
.. module:: pcapkit.protocols.application.cdp.protocol

:mod:`pcapkit.protocols.application.cdp.protocol` contains
:class:`~pcapkit.protocols.application.cdp.protocol.CDP` only, which implements
the extractor for the Cisco Discovery Protocol (CDP) of the CDP Packet Format
section of Cisco's *LAN Products Frame Formats* [*]_, which PPP carries as
``0x0207`` and SNAP as PID ``0x2000`` of Cisco's OUI ``00-00-0C``. Its packet
is:

======= ========= ===================== =========================================
Octets      Bits        Name                    Description
======= ========= ===================== =========================================
  0           0   ``cdp.version``             Version
  1           8   ``cdp.ttl``                 Time-to-Live, in seconds
  2          16   ``cdp.checksum``            Checksum
  4          32   ``cdp.tlvs``                Type/Length/Value Fields
======= ========= ===================== =========================================

Each type/length/value field is its Type and Length, two octets each, the Length
counting all three, then its Value. The Address count and the Capabilities take
four octets each, as Scapy reads them; an IP Prefix is a run of four-octet
networks, each with a one-octet mask. A malformed field is warned of and kept as
octets, and refused on construction. Under :envvar:`PCAPKIT_CHECKSUM_VERIFY`, a packet
the capture cut reports its checksum truncated rather than wrong.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.application.cdp.protocol.CDP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Utilities

   .. automethod:: _read_tlvs
   .. automethod:: _read_value
   .. automethod:: _make_value
   .. automethod:: _read_addresses
   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.application.cdp.schema

.. autoclass:: pcapkit.protocols.application.cdp.schema.CDP
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.cdp.data

.. autoclass:: pcapkit.protocols.application.cdp.data.CDP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.cdp.data.TLV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.cdp.data.Address
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.cdp.data.Prefix
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.cdp.const

.. versionadded:: 1.13.0

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.cdp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.cdp.mimic.MIMIC_VERSION
   :no-value:

.. autodata:: pcapkit.protocols.application.cdp.mimic.MIMIC_PADDING
   :no-value:

.. autofunction:: pcapkit.protocols.application.cdp.mimic._pad_odd

.. _mimic-mode-cdp:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. Wireshark's dissector reads
CDP under PPP, SNAP and GRE (``proto_reg_handoff_cdp``,
:file:`dissectors/packet-cdp.c`); DPKT's and Scapy 2.8.0's not under PPP, as
neither binds PPP's ``0x0207`` (:file:`dpkt/ppp.py`,
:file:`scapy/layers/ppp.py`): DPKT's reads EtherType ``0x2000``, its
``ETH_TYPE_CDP``, wherever it reads an EtherType, the PID of its ``LLC`` among
them (:file:`dpkt/ethernet.py`, :file:`dpkt/llc.py`, :file:`dpkt/gre.py`,
:file:`dpkt/sll.py`, :file:`dpkt/sll2.py`), and
Scapy binds ``CDPv2_HDR`` under SNAP's OUI ``00-00-0C`` alone
(:file:`scapy/contrib/cdp.py`). So under the DPKT and Scapy mimics, a packet PPP
carries is read as unset, and any other, under SNAP, after an EtherType or
alone, as the engine's CDP class reads it. A packet knows its carrier by the
code it was dispatched on, a :class:`~pcapkit.const.ppp.protocol.Protocol`
member from :class:`~pcapkit.protocols.link.ppp.protocol.PPP`, and a PID or an
EtherType from any other. A construction knows no
carrier, as neither engine's CDP class does, so it is built as the engine builds
one, whatever will carry it, and read back on PPP as unset.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - EtherType ``0x2000``, in Ethernet's and VLAN's ``type``, a PID SNAP
       reads as an EtherType, GRE's Protocol Type, and a ``protocol_type``
       :class:`~pcapkit.protocols.link.linux_sll.protocol.LinuxSLL` reads as an
       EtherType, each read as :meth:`Link._import_ethertype
       <pcapkit.protocols.link.link.Link._import_ethertype>` reads it
     - unset
     - kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as no
       EtherType registry holds ``0x2000``
   * -
     - ``wireshark``
     - read as CDP in GRE's Protocol Type, as ``proto_reg_handoff_cdp`` binds
       ``gre.proto``, which ``dissect_gre`` reads it through, but no
       ``ethertype``, the table tshark 5.0.1 reads SLL's and SLL2's
       ``protocol_type`` through (:file:`dissectors/packet-cdp.c`,
       :file:`dissectors/packet-gre.c`); in any other as unset
   * -
     - ``dpkt``
     - read as CDP in each, as ``Ethernet._typesw`` maps ``ETH_TYPE_CDP``, and
       Ethernet, its 802.1Q tags, ``LLC``, ``GRE``, ``SLL`` and ``SLL2`` read
       through it (:file:`dpkt/ethernet.py`, :file:`dpkt/llc.py`,
       :file:`dpkt/gre.py`, :file:`dpkt/sll.py`, :file:`dpkt/sll2.py`); a PID
       under an OUI SNAP does not read as an EtherType and so reads as unset, for
       the reason :ref:`mimic-mode-snap` gives
   * -
     - ``scapy``
     - as unset, as Scapy binds ``CDPv2_HDR`` to no EtherType, under
       ``CookedLinux`` and ``CookedLinuxV2`` as anywhere
       (:file:`scapy/contrib/cdp.py`)
   * - CDP, a version other than ``1``, :meth:`CDP.read
       <pcapkit.protocols.application.cdp.protocol.CDP.read>`
     - unset
     - it is warned of on a parse and read on, rebuilt byte-exactly, and refused
       on a fresh construction, as the frame format has it ``1``
   * -
     - ``wireshark``
     - read and built silently, as ``dissect_cdp`` reads version ``2`` and
       flags none (:file:`dissectors/packet-cdp.c`)
   * -
     - ``dpkt``
     - read and built silently, as DPKT's ``CDP`` reads and builds any version
       (:file:`dpkt/cdp.py`); on PPP as unset, where DPKT reads no CDP
   * -
     - ``scapy``
     - read and built silently, as ``CDPv2_HDR`` reads and builds any version
       (:file:`scapy/contrib/cdp.py`); on PPP as unset, where Scapy reads no CDP
   * - CDP, the checksum, :meth:`CDP.read
       <pcapkit.protocols.application.cdp.protocol.CDP.read>` and
       :meth:`CDP.make <pcapkit.protocols.application.cdp.protocol.CDP.make>`
     - unset
     - verified, and computed where it is not given, as :rfc:`1071` has it, an
       odd count's last octet padded with a zero; one given, zeros too, is built
       as given, as a rebuild gives the parsed one
   * -
     - ``wireshark``
     - as unset, but an odd count's last octet padded as Cisco pads it, as
       ``dissect_cdp`` verifies it (:file:`dissectors/packet-cdp.c`)
   * -
     - ``dpkt``
     - as unset, as DPKT's ``CDP`` computes it with ``in_cksum``, which pads an
       odd count's last octet with a zero, and verifies none
       (:file:`dpkt/cdp.py`, :file:`dpkt/dpkt.py`), but it computes one given as
       zeros again, which :mod:`pcapkit` does not follow, so that a rebuild gives
       the parsed octets back
   * -
     - ``scapy``
     - verified and computed as ``CDPv2_HDR`` computes it, which verifies none:
       ``_CDPChecksum._check_len`` pads an odd count's last octet as
       ``wireshark`` does but for ``0x80``, which it pads as a lower one, and one
       given, zeros too, is built as given (:file:`scapy/contrib/cdp.py`); on PPP
       as unset, where Scapy reads no CDP, so a packet PPP carried, rebuilt alone
       by ``CDP.from_data``, knows no carrier, and its checksum status may differ
       from the parse's

.. rubric:: Footnotes

.. [*] https://web.archive.org/web/20000914194913/http://www.cisco.com/univercd/cc/td/doc/product/lan/trsrb/frames.pdf
