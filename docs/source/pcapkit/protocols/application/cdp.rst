CDP - Cisco Discovery Protocol
==============================

.. module:: pcapkit.protocols.application.cdp
.. module:: pcapkit.protocols.application.cdp.protocol

:mod:`pcapkit.protocols.application.cdp.protocol` contains
:class:`~pcapkit.protocols.application.cdp.protocol.CDP` only, which implements
the extractor for the Cisco Discovery Protocol (CDP) of the CDP Packet Format
section of Cisco's *LAN Products Frame Formats* [*]_, which PPP carries as
``0x0207``. Its packet is:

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
octets, and refused on construction. Under ``PCAPKIT_CHECKSUM_VERIFY``, a packet
the capture cut reports its checksum truncated rather than wrong. CDP is read
under PPP alone, since its SNAP binding waits on an OUI registry (:issue:`3986`).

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

   .. automethod:: _make_data
   .. automethod:: _read_tlvs
   .. automethod:: _read_value
   .. automethod:: _make_value
   .. automethod:: _read_addresses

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

.. _mimic-mode-cdp:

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
     - as unset, since DPKT's ``PPP`` binds nothing at ``0x0207``
       (:file:`dpkt/ppp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy 2.8.0 binds ``CDPv2_HDR`` under SNAP alone
       (:file:`scapy/contrib/cdp.py`)
   * - CDP, the checksum of an odd count of octets, :meth:`CDP.read
       <pcapkit.protocols.application.cdp.protocol.CDP.read>`
     - unset
     - verified and computed as :rfc:`1071` has it, the last octet padded with
       a zero
   * -
     - ``wireshark``
     - verified and computed as Cisco pads the last octet, as ``dissect_cdp``
       verifies it (:file:`dissectors/packet-cdp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT's ``PPP`` binds nothing at ``0x0207``
       (:file:`dpkt/ppp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy 2.8.0 binds ``CDPv2_HDR`` under SNAP alone
       (:file:`scapy/contrib/cdp.py`)

.. rubric:: Footnotes

.. [*] https://web.archive.org/web/20000914194913/http://www.cisco.com/univercd/cc/td/doc/product/lan/trsrb/frames.pdf
