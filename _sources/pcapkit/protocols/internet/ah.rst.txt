AH - Authentication Header
==========================

.. module:: pcapkit.protocols.internet.ah
.. module:: pcapkit.protocols.internet.ah.protocol

:mod:`pcapkit.protocols.internet.ah.protocol` contains
:class:`~pcapkit.protocols.internet.ah.protocol.AH`, the extractor for
Authentication Header (AH) [*]_, and the security association and status
types that verify its ICV. The AH structure:

======= ========= ======================= ===================================
Octets      Bits        Name                    Description
======= ========= ======================= ===================================
  0           0   ``ah.next``               Next Header
  1           8   ``ah.length``             Payload Length
  2          16   ``ah.reserved``           Reserved (must be zero)
  4          32   ``ah.spi``                Security Parameters Index (SPI)
  8          64   ``ah.seq``                Sequence Number Field
  12         96   ``ah.icv``                Integrity Check Value (ICV)
======= ========= ======================= ===================================

.. autoclass:: pcapkit.protocols.internet.ah.protocol.AH
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length
   .. autoproperty:: payload
   .. autoproperty:: protocol
   .. autoproperty:: protochain

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: id
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _record_status
   .. automethod:: _verify_icv

Integrity Verification
----------------------

Given an :class:`~pcapkit.protocols.internet.ah.protocol.AHContext`, the ICV is
verified over what :rfc:`4302#section-3.3.3` has it cover: the enclosing IP layer
as the receiver sees it, the Authentication Header with its ICV zeroed and any
padding kept, everything after it, and the high-order bits of an Extended
Sequence Number (:issue:`2965`). The context is supplied as ESP's is, through
:mod:`pcapkit.corekit.context`, and both may be given at once:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.internet.ah.protocol import AHAssociation, AHContext

   sa = AHAssociation(
       spi=0x1234,
       integrity='HMAC-SHA-256-128',
       integrity_key=bytes.fromhex('00' * 32),
       destination='192.0.2.1',   # optional, matched against the final destination
   )
   extraction = pcapkit.extract('ah.pcap', context=AHContext(sa))

The IP layer verifies the Authentication Headers it carries once parsed,
giving the octets ahead of each as the receiver sees them:

.. list-table::
   :header-rows: 1

   * - Layer
     - Zeroed or replaced (:rfc:`4302` §3.3.3.1, Appendix A)
   * - IPv4, :meth:`IPv4._ah_input
       <pcapkit.protocols.internet.ipv4.protocol.IPv4._ah_input>`
     - DSCP and ECN, flags, fragment offset, TTL and checksum zeroed; each
       option but End of Option List, No Operation, Security, Extended Security,
       Commercial Security, Router Alert and Sender Directed Multi-Destination
       Delivery zeroed whole; the destination a source route's last address
   * - IPv6, :meth:`IPv6._ah_input
       <pcapkit.protocols.internet.ipv6.protocol.IPv6._ah_input>`
     - Traffic Class, Flow Label and Hop Limit zeroed; the data of each option
       whose type says it may change en route zeroed; a Home Address option
       swapped with the source (:rfc:`6275#section-9.3.1`); a Routing header of
       Type 0 or 2 as it reads with Segments Left zero, the destination its last
       address (:rfc:`6275#section-6.4`); a Fragment header of a whole packet
       removed

Where those octets cannot be given, the status is
:attr:`~pcapkit.protocols.internet.ah.protocol.AHStatus.NO_IP_HEADER`, and no
warning is issued: an Authentication Header parsed on its own, a fragment, which
:rfc:`4302#section-3.4.1` has reassembled first, a Routing header of another type
or any other extension header ahead of it, whose mutable fields Appendix A2 does
not define -- :rfc:`8754#section-7.5` leaves AH undefined over a Segment Routing
Header -- or another Authentication Header, inserted after this one's ICV was
computed. With :envvar:`PCAPKIT_MIMIC` at ``scapy``, both views and the
high-order bits are Scapy's instead (:ref:`mimic-mode-ah`).

An ``AUTH_AES_*_GMAC`` ICV field holds an 8-octet IV ahead of the 16-octet tag
(:rfc:`4543` §4), and 4 octets of padding under IPv6 (:rfc:`4543` Errata ID
3643). Only the tag is zeroed, since §7 has the IV in the AAD, and the nonce is
the SA's salt and that IV (§3.2). The salt ends the integrity keying material,
as IKEv2 derives it (§5.4), unless given as ``salt``:

.. code-block:: python

   sa = AHAssociation(
       spi=0x1234,
       integrity='AES_128_GMAC',
       integrity_key=bytes.fromhex('00' * 16 + '01020304'),   # the key, then the salt
   )

Known Limitations
~~~~~~~~~~~~~~~~~

* The ICV is *verified*, never computed: :meth:`AH.make
  <pcapkit.protocols.internet.ah.protocol.AH.make>` writes ``icv`` as given.
* The integrity algorithms are :data:`~pcapkit.corekit.ipsec.INTEGRITY_SUITES`,
  which ESP shares. ``AUTH_AES_CMAC_96``, ``AUTH_AES_XCBC_96`` and
  ``AUTH_AES_*_GMAC`` need the optional |cryptography|_ dependency, the
  ``crypto`` :ref:`extra <extras>`, and are
  :attr:`~pcapkit.protocols.internet.ah.protocol.AHStatus.UNSUPPORTED` without it.
* As for ESP, an ESN is inferred, never re-synchronised, anti-replay is not
  performed, and an ICV failure is reported rather than raised.

.. autoclass:: pcapkit.protocols.internet.ah.protocol.AHStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.ah.protocol.AHAssociation
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: integrity_key
   .. autoproperty:: salt
   .. autoproperty:: icv_length
   .. autoproperty:: seq

   .. rubric:: Methods

   .. automethod:: matches
   .. automethod:: unavailable
   .. automethod:: extend
   .. automethod:: advance
   .. automethod:: compute_icv

   .. rubric:: Data Models

   .. automethod:: __repr__

.. autoclass:: pcapkit.protocols.internet.ah.protocol.AHContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: associations

   .. rubric:: Methods

   .. automethod:: protocol
   .. automethod:: register
   .. automethod:: match

   .. rubric:: Data Models

   .. automethod:: __repr__

.. _mimic-mode-ah:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. Only Scapy verifies an AH
ICV: ``dissect_ah`` in Wireshark's :file:`epan/dissectors/packet-ipsec.c` adds
the ICV to the tree unchecked, so ``wireshark`` is as unset at each site.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - AH, :meth:`AHAssociation.extend
       <pcapkit.protocols.internet.ah.protocol.AHAssociation.extend>`
     - unset
     - under Extended Sequence Numbers, a packet's high-order 32 bits are
       inferred from the highest sequence number the SA has authenticated
       (:rfc:`4302` Appendix B2.2)
   * -
     - ``wireshark``
     - as unset, since Wireshark verifies no AH ICV
       (:file:`dissectors/packet-ipsec.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT keeps no SA: ``AH`` holds the SPI, the Sequence
       Number and the ICV alone (:file:`dpkt/ah.py`)
   * -
     - ``scapy``
     - they are the SA's ``seqh`` as is, as ``AuthAlgo.verify`` appends the
       SA's ``esn``. It raises ``IPSecIntegrityError`` for an ICV field
       shorter than the SA's ICV, as for a wrong one, which :mod:`pcapkit` does
       not follow, as such a field holds no whole ICV to compare, so it is
       :attr:`~pcapkit.protocols.internet.ah.protocol.AHStatus.TRUNCATED`
       (:file:`scapy/layers/ipsec.py`)
   * - AH over IPv4, :meth:`IPv4._ah_input
       <pcapkit.protocols.internet.ipv4.protocol.IPv4._ah_input>`
     - unset
     - the header as :rfc:`4302#section-3.3.3.1.1` and Appendix A1 have the
       receiver see it, the ICV covering the datagram; a fragment is refused
       (:rfc:`4302#section-3.4.1`)
   * -
     - ``wireshark``
     - as unset, since Wireshark verifies no AH ICV
       (:file:`dissectors/packet-ipsec.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT verifies no AH ICV (:file:`dpkt/ah.py`)
   * -
     - ``scapy``
     - as ``zero_mutable_fields(pkt, sending=False)`` gives it: a fragment is
       verified as captured, the destination is as captured whatever a source
       route holds, each option is zeroed whole unless its number, the low five
       bits of its type, is one ``IMMUTABLE_IPV4_OPTIONS`` lists, read by number
       past an End of Option List too, and the ICV covers the octets captured
       past Total Length. It zeroes the Flags but keeps the Fragment Offset,
       which :mod:`pcapkit` does not follow, as a fragment with an offset is
       left unparsed, so no AH there is verified. An option whose fields run
       past the options, which Scapy keeps as ``Raw``, makes it raise
       ``AttributeError`` reading that ``Raw``'s ``option``, which
       :mod:`pcapkit` does not follow, as it sizes each option by its Length
       and gives a status rather than raising (:file:`scapy/layers/ipsec.py`,
       :file:`scapy/layers/inet.py`)
   * - AH over IPv6, :meth:`IPv6._ah_input
       <pcapkit.protocols.internet.ipv6.protocol.IPv6._ah_input>`
     - unset
     - the headers ahead of AH as :rfc:`4302#section-3.3.3.1.2` and Appendix
       A2 have the receiver see them, the ICV covering the packet; a fragment,
       a Routing header of a type other than 0 and 2, two with segments left,
       and any other header Appendix A2 does not define are refused
   * -
     - ``wireshark``
     - as unset, since Wireshark verifies no AH ICV
       (:file:`dissectors/packet-ipsec.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT verifies no AH ICV (:file:`dpkt/ah.py`)
   * -
     - ``scapy``
     - as ``zero_mutable_fields(pkt, sending=False)`` gives it: option data is
       zeroed as unset but for an RPL Option's of type 0x63, a Home Address
       option is as captured, and a Routing header, a Fragment header or an
       SRH ends the walk, so it and the headers after it are as captured and
       none is refused; the ICV covers the octets captured past Payload
       Length. A Mobility, HIP or Shim6 header ahead, after which Scapy
       dissects no AH, and another AH ahead, since Scapy verifies only the
       first, are refused as unset (:file:`scapy/layers/ipsec.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.ah.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.internet.ah``, with no alias: the module moved here
   (:issue:`2534`).

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.internet.ah.schema.AH_HEADER_LEN``, now
   :data:`pcapkit.corekit.const.ip_header.AH_HEADER_LEN` (:issue:`2883`).

.. autoclass:: pcapkit.protocols.internet.ah.schema.AH
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.internet.ah.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.internet.ah``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.internet.ah.data.AH
   :members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/IPsec
