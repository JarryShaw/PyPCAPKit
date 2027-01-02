Help Wanted
===========

.. important::

   This page is the maintained copy of the project's enhancement proposals, kept
   in step with the code. The `discussion thread
   <https://github.com/JarryShaw/PyPCAPKit/discussions/106>`__ holds them as first
   raised; here an implemented proposal is described as implemented, and only open
   work is asked for. Leave notes in the thread rather than against this page.

Pull requests for any open item, and new ideas of your own, are very
welcome. For questions, leave a note in the `discussion thread
<https://github.com/JarryShaw/PyPCAPKit/discussions/106>`__ or under the `Q&A
category <https://github.com/JarryShaw/PyPCAPKit/discussions/categories/q-a>`__.

.. note::

   This page tracks **feature requests**, not defects. A defect that work on an
   item turns up goes in `the issue tracker
   <https://github.com/JarryShaw/PyPCAPKit/issues>`__ and is linked from here. A
   design question that needs a decision before anyone can implement it is a
   request, and belongs here.

Wish you enjoy **PyPCAPKit**!!!

More Protocols, More!!!
-----------------------

Every protocol not decoded is wanted. Adding one is self-contained: a package
holding a protocol, a schema and a data class (:ref:`protocol-family-grouping`),
as sketched in
`discussion #251 <https://github.com/JarryShaw/PyPCAPKit/discussions/251>`__,
whose reply is the closest thing to a step-by-step guide. Outstanding, by TCP/IP
layer and alphabetically, each with its issue:

* Link Layer: FDDI (:issue:`3005`), Geneve (:issue:`3113`), VXLAN (:issue:`3112`)
* Internet Layer: Shim6's Keepalive, Probe and Error messages and its option
  contents (:issue:`3014`), which
  :class:`~pcapkit.protocols.internet.shim6.protocol.Shim6` keeps as octets
* Transport Layer: QUIC (:issue:`3001`)
* Application Layer: BFD (:issue:`3118`), IKE (:issue:`3125`), Kerberos
  (:issue:`3122`), LACP (:issue:`3116`), LDAP (:issue:`2988`), LLDP
  (:issue:`3114`), mDNS and LLMNR (:issue:`3128`), NetBIOS (:issue:`3120`),
  ONC/RPC (:issue:`2992`), OSPF's packet bodies and LSAs (:issue:`3119`), RTP
  (:issue:`2995`), SIP (:issue:`2998`), SMB (:issue:`3121`), SSDP
  (:issue:`3129`), syslog (:issue:`3127`), Telnet (:issue:`3004`), VRRP
  (:issue:`3117`), XMPP (:issue:`3020`)

QUIC sits in transport, where :issue:`2805` placed it, as it placed RSVP in
application beside OSPF.

For a protocol |pycrate|_ ships, :mod:`pcapkit` dissects the protocol structure
itself, and ASN.1 or XML payloads go through |pycrate|_ or another parser, as the
members of :class:`~pcapkit.protocols.application.ap.protocol.AP` and
:class:`~pcapkit.protocols.application.snmp.protocol.SNMP` do (:issue:`3106`).

**Done**: :class:`~pcapkit.protocols.link.ppp.protocol.PPP` and
:class:`~pcapkit.protocols.link.pppoe.protocol.PPPoE` (:issue:`2817`),
:class:`~pcapkit.protocols.application.dns.protocol.DNS` (:issue:`2816`), and
MLDv1 and MLDv2 in :class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6`
(:issue:`2812`).

**Done** in 1.9.0:

* Neighbor Discovery in ICMPv6 (:issue:`2934`): types 133 to 137 (:rfc:`4861`),
  and their options through
  :attr:`ICMPv6.__option__ <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.__option__>`;
  an option with no entry there keeps its octets.
* :class:`~pcapkit.protocols.link.llc.protocol.LLC` and
  :class:`~pcapkit.protocols.link.snap.protocol.SNAP` (:issue:`2936`), behind an
  802.3 length field, an 802.11 data frame carrying an MSDU, and ``ATM_RFC1483``.
* STP, RSTP and MSTP behind LLC address ``0x42``, as the members of
  :class:`~pcapkit.protocols.application.stp.protocol.STP` (:issue:`3115`).

**Done** in 1.10.0:

* DHCP and BOOTP over UDP ports 67 and 68 (:issue:`2959`), as the members of
  :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`; an option a DHCP
  message carries more than once is concatenated per :rfc:`3396`
  (:issue:`3200`). Decoding the specified options read generically is
  :issue:`3544`.
* :class:`~pcapkit.protocols.application.smtp.protocol.SMTP` over TCP ports 25 and
  587 (:issue:`2960`) and :class:`~pcapkit.protocols.application.pop3.protocol.POP3`
  over TCP port 110 (:issue:`2964`), reading their lines through
  :mod:`pcapkit.utilities.lines`, which FTP, IMAP and NNTP share.
* Inverse Neighbor Discovery in ICMPv6, types 141 and 142 (:rfc:`3122`,
  :issue:`3449`), and its Source and Target Address List options
  (:issue:`3416`).

**Done** in 1.11.0:

* :class:`~pcapkit.protocols.application.ssh.protocol.SSH` over TCP port 22
  (:issue:`2967`): the :rfc:`4253` version exchange, and the binary packets sent
  before the first key exchange ends; those after ``SSH_MSG_NEWKEYS`` are
  encrypted, and stay :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.
* NTP over UDP port 123 (:issue:`2968`), as the members of
  :class:`~pcapkit.protocols.application.ntp.protocol.NTP`:
  :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage` for Modes
  0 to 5, and :class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`
  for Mode 6. Its timestamps are
  :class:`~pcapkit.corekit.ntp_timestamp.NTPTimestamp`, which the Mobility Header
  reads too.
* :class:`~pcapkit.protocols.application.imap.protocol.IMAP` over TCP port 143
  (:issue:`2972`), IMAP4rev2 and IMAP4rev1 with the non-synchronizing literals of
  :rfc:`7888`. A literal is framed by its count rather than cut at a CRLF, so IMAP
  reads its own lines, and writes them through
  :func:`~pcapkit.utilities.lines.join_lines`.
* :class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` over UDP ports 546
  and 547 (:issue:`2973`), a member of the DHCP family by name (:issue:`3624`),
  with a decoder for every option IANA registers (:issue:`3601`), the Kerberos
  ones through |pycrate|_ (:issue:`3632`).

**Done** in 1.12.0:

* :class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` at EtherType ``0x888E``
  (:issue:`2974`), whose EAPOL-EAP body is
  :class:`~pcapkit.protocols.link.eap.protocol.EAP` (:rfc:`3748`), a protocol of its
  own that PPP and RADIUS carry too: a carrier is not in its payload's family
  (:ref:`protocol-family-grouping`).
* L2TPv3 (:issue:`2976`) and L2F (:issue:`3011`), as the members
  :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3` and
  :class:`~pcapkit.protocols.link.l2f.protocol.L2F` of
  :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`, bound as
  `Registered, but Not Dissected`_ below gives.
* PPP's EAP, CCP, ECP, LQR and BAP/BACP, and its Multi-Link fragments
  (:issue:`2978`), and the bodies of 802.11 management frames with their
  information elements (:issue:`2975`).
* MQTT 3.1.1 and 5.0 over TCP port 1883 (:issue:`2977`), as the members of
  :class:`~pcapkit.protocols.application.mqtt.protocol.MQTT`; a packet whose octets
  do not tell the versions apart takes the one an
  :class:`~pcapkit.protocols.application.mqtt.protocol.MQTTContext` names.
* SNMP over UDP ports 161 and 162 (:issue:`2979`), as the members of
  :class:`~pcapkit.protocols.application.snmp.protocol.SNMP`: SNMPv1 through
  |pycrate|_'s own module, and SNMPv2c and SNMPv3 through its ``pycrate_asn1c``
  compiles in :mod:`pcapkit.protocols.application.snmp.asn1` (:issue:`3688`), until
  |pycrate|_ ships them (:issue:`3697`). An ``encryptedPDU`` stays octets, as no
  key is known to decrypt it.
* :class:`~pcapkit.protocols.application.nntp.protocol.NNTP` over TCP port 119
  (:issue:`2980`), reading its lines through :mod:`pcapkit.utilities.lines`.
* The 3GPP and O-RAN application protocols |pycrate|_ ships (:issue:`3012`), as
  the members of :class:`~pcapkit.protocols.application.ap.protocol.AP`, the base
  NGAP joins, each bound to its SCTP PPIDs.
* The SCTP payload protocols an RFC specifies (:issue:`3010`):
  :class:`~pcapkit.protocols.application.tali.protocol.TALI`, ASAP and ENRP on
  :class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool`,
  :class:`~pcapkit.protocols.application.simco.protocol.SIMCO`,
  :class:`~pcapkit.protocols.application.ddp.protocol.DDP` and
  :class:`~pcapkit.protocols.application.forces.protocol.ForCES`, and HTTP at PPID
  63, which IANA registers as HTTP/SCTP.
* :class:`~pcapkit.protocols.application.radius.protocol.RADIUS` over UDP ports
  1812, 1813 and 3799 (:issue:`3123`), each value read by its attribute's data
  type, an enumerated one as the member of IANA's value registry naming it
  (:issue:`3706`), and its EAP-Message attributes joined into one EAP
  (:rfc:`3579#section-3.1`).

**Done** in 1.13.0:

* BGP over TCP port 179, as the members of
  :class:`~pcapkit.protocols.application.bgp.protocol.BGP`: BGP-4 (:issue:`2981`)
  and BGP-1 to BGP-3 (:issue:`3749`). A message naming no version takes the one a
  :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` names, or BGP-4
  without one.
* RIP over UDP ports 520 and 521 (:issue:`2982`): 520 binds
  :class:`~pcapkit.protocols.application.rip.protocol.RIP`, which picks RIPv1 or
  RIPv2 by the Version octet, and 521
  :class:`~pcapkit.protocols.application.ripng.protocol.RIPng`.
* :class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` at IP protocol 46
  (:issue:`2985`), each object decoded where :rfc:`2205`, RSVP-TE (:rfc:`3209`),
  :rfc:`2210`, :rfc:`2747` or :rfc:`2750` gives its Class-Num and C-Type a format,
  and kept as octets otherwise.
* :class:`~pcapkit.protocols.link.mpls.protocol.MPLS` label stacks (:issue:`3013`)
  behind EtherTypes ``0x8847`` and ``0x8848``, PPP ``0x0281`` and ``0x0283``,
  LinkType 219, IP protocol 137 and UDP destination port 6635, their entropy, GAL
  and MNA labels checked (:issue:`3742`).
* :class:`~pcapkit.protocols.internet.shim6.protocol.Shim6` at IP protocol 140
  (:issue:`3982`): the payload extension header, and each control message's fixed
  part and option headers (:rfc:`5533#section-5`).
* The Segment Routing Header (:rfc:`8754`) and CRH-16 and CRH-32 (:rfc:`9631`) in
  :class:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route`
  (:issue:`2984`), an SRH's HMAC TLV verified as
  `Checksum and Integrity Verification`_ describes (:issue:`3748`).
* The remaining specified ICMPv4 and ICMPv6 message types (:issue:`2983`,
  :issue:`2986`), but RPL's (:issue:`2991`), with :rfc:`4884`'s extension
  structure after a quoted datagram; and the rest of ICMPv6's SEND options, and
  its 6LoWPAN-ND and AP-ND ones (:issue:`3545`).
* TCP's remaining options (:issue:`2987`): SCPS-TP's, kinds 20 to 23, TCP-ENO
  (:rfc:`8547`), AccECN (:rfc:`9768`), MPTCP's MP_TCPRST, and the ExID of kinds
  253 and 254.
* UDP options in the surplus area past the UDP Length (:rfc:`9868`,
  :issue:`4332`, :issue:`4437`), a FRAG's fragments reassembled as
  `Reassembly Beyond IP and TCP`_ describes (:issue:`4438`).
* PPP's specified control protocols, and
  :class:`~pcapkit.protocols.application.cdp.protocol.CDP` and NTCIP's
  :class:`~pcapkit.protocols.transport.t2.protocol.T2` at PPP ``0x0207`` and
  ``0x00C1`` (:issue:`3546`). SNAP hands CDP on too, as PID ``0x2000`` under
  Cisco's OUI ``00-00-0C`` (:issue:`3986`).

ECN is decoded where its bits are a field of their own: IPv4's as ``tos.ecn``, a
:class:`~pcapkit.const.ipv4.tos_ecn.ToSECN`, beside its precedence and
type-of-service bits, and TCP's as the ``ns``, ``cwr`` and ``ece`` flags. IPv6
keeps its Traffic Class as one integer, ``class``; splitting it into DSCP and ECN
is :issue:`3000`.

Several protocols came in pairs that wanted a shared abstract base rather than two
independent implementations, in the way
:class:`~pcapkit.protocols.internet.ip.protocol.IP` and
:class:`~pcapkit.protocols.internet.ipsec.protocol.IPsec` cover their families.
**Done**:
:class:`~pcapkit.protocols.internet.icmp.protocol.ICMP` is the base of ICMPv4 and
ICMPv6, :class:`~pcapkit.protocols.link.linux_sll.protocol.LinuxSLL` that of the two
Linux cooked-capture headers, and
:class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2`,
:class:`~pcapkit.protocols.application.tls.protocol.TLS` and
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` share
:class:`~pcapkit.protocols.application.ssl.protocol.SSL` as their base by name, and only
TLS and DTLS share its record layer -- see the `DTLS`_ section
below. :class:`~pcapkit.protocols.link.vlan.protocol.VLAN` is the closer precedent
for a pair whose *layout* is identical -- it holds the whole of the tag, and
:class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag` and
:class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag` add only how each names itself.
**Done** in 1.13.0: a base that picks its member, as ICMP and LinuxSLL do, derives
:class:`~pcapkit.protocols.family.VersionedBase` (:issue:`3945`).

.. note::

   Some of these have an empty, protocol-named file under a
   ``NotImplemented`` folder. **Those files are not a roadmap.** They are
   scratch reminders, so a stub's presence does not mean a protocol is planned or
   claimed, and its absence does not mean the protocol is unwanted:
   ``QUIC`` has no stub and is on the list above,
   while **NGAP** has none either and is implemented. Take this page as the
   record and ignore the folder.

SCTP
~~~~

**Done.** :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` is a first-class
transport layer protocol implemented per :rfc:`9260`: the common header, every
chunk type, chunk parameter and error cause the RFC defines, and CRC32c checksum
verification. It also reads and builds the I-DATA and I-FORWARD-TSN chunks
(:rfc:`8260`), the FORWARD TSN chunk and Forward-TSN-Supported parameter
(:rfc:`3758`), the PAD chunk and Padding parameter (:rfc:`4820`), and the
Supported Extensions parameter (:rfc:`5061`) (:issue:`2811`).

Unlike its siblings, it dispatches the next layer on the *payload protocol
identifier* of the first DATA or I-DATA chunk through
:func:`~pcapkit.foundation.registry.protocols.transport.register_sctp`, not on port
numbers, so :func:`~pcapkit.foundation.registry.protocols.transport.register_apptype`
deliberately does not fan out to it.

The registered-but-unimplemented type codes are wanted. IANA registers
more chunk types, chunk parameters and error causes than these
(:doc:`/pcapkit/const/sctp` lists them), and the surplus falls through to the
generic handlers: a capture using one parses, but yields an opaque chunk
instead of its fields. AUTH, ASCONF, ASCONF-ACK, RE-CONFIG and the DTLS chunk,
with their parameters and error causes, and the Zero Checksum Acceptable
parameter, are :issue:`2989`.

**Done** in 1.9.0: its user messages are reassembled (:issue:`2935`), and in
1.10.0 on the DPKT and Scapy engines as well (:issue:`3188`), as
`Reassembly Beyond IP and TCP`_ below describes. **Done** in 1.11.0: its
associations are traced as flows (:issue:`3198`), as that section describes, and
the payloads of its over-DTLS PPIDs are read as DTLS records (:issue:`2971`), as
`DTLS`_ below describes. Dispatching every DATA or I-DATA chunk of a bundle, not
only the first, is :issue:`2993`.

ESP
~~~

**Done.** :class:`~pcapkit.protocols.internet.esp.protocol.ESP` parses without keys, and
decrypts when a Security Association is supplied through the protocol keyed
:mod:`pcapkit.corekit.context` channel.

The enumerations under :doc:`/pcapkit/const/esp` --
:class:`~pcapkit.const.esp.cipher.Cipher` and
:class:`~pcapkit.const.esp.integrity.Integrity` -- carry every transform IANA has
registered, and :data:`~pcapkit.protocols.internet.esp.protocol.CIPHER_SUITES` and
:data:`~pcapkit.corekit.ipsec.INTEGRITY_SUITES`, which AH shares, hold the ones
applied, which :doc:`/pcapkit/protocols/internet/esp` tabulates.

**Done** in 1.10.0: AES-CTR [:rfc:`3686`], AES-CCM at every tag length
[:rfc:`4309`], ChaCha20-Poly1305 [:rfc:`7634`], ``ENCR_NULL_AUTH_AES_GMAC``
[:rfc:`4543`], Camellia-CBC [:rfc:`5529`] and AES-CMAC-96 [:rfc:`4494`]
(:issue:`2958`) join AES-CBC, AES-GCM, HMAC-SHA1-96 and the :rfc:`4868` HMAC-SHA2
truncations; and Extended Sequence Numbers arrive with the implicit-IV
transforms of :rfc:`8750` (:issue:`2963`).

**Done** in 1.11.0: the MGM [:rfc:`9227`] family, on ``gostcrypto``
(:issue:`3009`), and Camellia-CTR, Camellia-CCM [:rfc:`5529`] and AES-XCBC-MAC-96
[:rfc:`3566`] (:issue:`3550`), which run in-tree on |cryptography|_'s Camellia-ECB
and AES-ECB, as it has no primitive for those modes. The rest of the registry is
refused, as :doc:`/pcapkit/protocols/internet/esp` tabulates, the AES-GMAC
integrity transforms among them, which belong to AH alone (:rfc:`4543` §5.3) and
which AH verifies (:issue:`3652`). An unsupported algorithm is refused loudly,
when the Security Association is constructed rather than when a packet is read,
so nothing decodes wrongly in the meantime.

Mobility Header
~~~~~~~~~~~~~~~

**Done.**
:class:`~pcapkit.protocols.internet.mh.protocol.MH` decodes and constructs the whole
registry: **every registered message data type**, **every CGA extension**, and
**every registered option**. Every one of them is registered in
:attr:`~pcapkit.protocols.internet.mh.protocol.MH.__message__`,
:attr:`~pcapkit.protocols.internet.mh.protocol.MH.__option__` or
:attr:`~pcapkit.protocols.internet.mh.protocol.MH.__extension__` with both a ``_read_``
and a ``_make_`` handler.

Every message type and every one of those options round-trips byte-for-byte
through the public API -- ``make`` then ``read`` then ``make`` again reproduces
the same octets, which
:file:`tests/protocols/test_option_roundtrip_unit.py` checks for the whole
registry. The **CGA extensions round-trip end to end as well**: the CGA
Parameters option (type 12) is the only thing that can carry a CGA extension on
the wire, so registering it reached the whole
:attr:`~pcapkit.protocols.internet.mh.protocol.MH.__extension__` registry with it, and no
``mh-extension`` entry appears in that test's ``EXPECTED_FAILURES``.

The sub-registries are the easy half: binding revocation types and triggers,
handoff indicators, access network identifier sub-options, flow identification
and flow binding sub-options, LMA-controlled MAG parameters, DNS update status,
traffic selector formats and QoS attributes are all generated in full under
:doc:`/pcapkit/const/mh`. Value sets that IANA does not register live in
:mod:`pcapkit.protocols.internet.mh.protocol` rather than in :mod:`pcapkit.const.mh`:
the localized routing acknowledgment status codes of
:rfc:`6705#section-10.2`
(:class:`~pcapkit.protocols.internet.mh.protocol.LocalizedRoutingStatus`) and the local
mobility anchor address option codes of :rfc:`5949#section-6.2.2`
(:class:`~pcapkit.protocols.internet.mh.protocol.LMAAddressCode`). Sets from :rfc:`5568`
live there alongside them.

**Done** in 1.9.0 (:issue:`2937`): **the payloads that belong to another
protocol** -- the :rfc:`3810` MLD or :rfc:`3376` IGMP address records of the
multicast options (54, 56, 57, 60 and 61), and the :rfc:`6088` range lists of the
traffic selectors of :rfc:`6089` and :rfc:`7222` -- are parsed as the protocol class
a **per-payload registry** holds, and are
:class:`~pcapkit.protocols.misc.raw.protocol.Raw` where none is registered, as an
unregistered dispatch is everywhere else in the package.
:attr:`MH.__selector__ <pcapkit.protocols.internet.mh.protocol.MH.__selector__>` is
keyed on
:attr:`~pcapkit.protocols.internet.mh.schema.TrafficSelectorSuboption.ts_format`,
and :attr:`MH.__multicast__ <pcapkit.protocols.internet.mh.protocol.MH.__multicast__>`
on the option and the octet naming its payload's format: ``protocol`` on option 54,
``igmp_type`` and ``mld_type`` on 56 and 57, and ``code`` on 60 and 61. Not the
``M`` flag on option 54, which selects the routing mode rather than the record
format [:rfc:`7028#section-5.1.2`]. A format octet its RFC rules out warns and
keeps the payload raw.

A payload is parsed apart from the frame rather than through
:meth:`~pcapkit.protocols.protocol.Protocol._decode_next_layer`, which appends to
the frame's protocol chain: an MLD address record inside a mobility option does not
follow MH on the wire, so in that chain ``layer=`` and ``protocol=`` limits would
behave wrongly.

What is left is the dissectors to register: :issue:`2994` for the MLD and IGMPv3
records and :issue:`2990` for the :rfc:`6088` traffic selectors.

Wire-format traps are worth knowing before touching this code, since each
looks like an ordinary field and is not:

* :rfc:`7411`'s multicast options measure their length field in **32-bit
  words**, and exclude the option-code and status octets as well as the type and
  length ones -- so the option occupies ``4 + length * 4`` octets, not
  ``length + 2``.
* :rfc:`5213#section-8.8`'s timestamp is **not** an :rfc:`1305` NTP timestamp,
  though the mobility header carries both. It counts from the UNIX epoch in a
  48/16 fixed-point split, where NTP counts from 1900 in a 32/32 one, so reading
  one as the other is wrong in the epoch and in both field widths. They have
  separate types for that reason:
  :class:`~pcapkit.protocols.internet.mh.data.PMIPv6Timestamp` and
  :class:`~pcapkit.corekit.ntp_timestamp.NTPTimestamp`.

DTLS
~~~~

**Done** for the record layer and the handshake messages:
:class:`~pcapkit.protocols.application.tls.protocol.TLS` (SSLv3, :rfc:`6101`; TLS
1.0, :rfc:`2246`; TLS 1.1, :rfc:`4346`; TLS 1.2, :rfc:`5246`; TLS 1.3,
:rfc:`9846`) and :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` (DTLS
1.0, :rfc:`4347`; DTLS 1.2, :rfc:`6347`; DTLS 1.3, :rfc:`9147`) share
:class:`~pcapkit.protocols.application.ssl.protocol.SSL` as their record-layer base --
content type, legacy version, length, and content-type dispatch -- with
DTLS's own divergence (the epoch/sequence-number pair in its record header,
and the fragment header each handshake message carries) staying in
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` alone. ``ClientHello`` and
``ServerHello`` decode down to their cipher suite(s), compression method(s)
and extension list, and ``EncryptedExtensions`` down to its extension list.

**Done** in 1.11.0: every other handshake message an RFC defines decodes, but for
``ServerKeyExchange`` and ``ClientKeyExchange`` and for ``message_hash``, which is
never sent; so do a ``heartbeat`` record, and DTLS's ``ack`` record
(:issue:`2969`). **Done** in 1.12.0: ``ServerKeyExchange`` and
``ClientKeyExchange``, whose structure the cipher suite selects, decode by the
suite a ``ServerHello`` before them in their record names (:issue:`3653`), or else
the one a :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext` carries
across records and directions (:issue:`3679`), since a ``ClientKeyExchange`` comes
from the client and the ``ServerHello`` from the server. The caller supplies that
context, which stands for one connection, as the layers below hand TLS no
endpoints. Without a suite, under TLS and DTLS 1.3, and wherever the suite gives
no layout, the body stays octets, as :doc:`/pcapkit/protocols/application/ssl`
details. An extension body decodes where
:attr:`SSL.__extension__ <pcapkit.protocols.application.ssl.protocol.SSL.__extension__>`
registers a decoder for its type, as it does for every type an RFC, an
Internet-Draft or an ETSI specification defines (:issue:`2810`, :issue:`2966`),
and only in the messages its RFC defines it in; it stays raw octets elsewhere,
where none is registered, as for ``connection_id_deprecated`` and
``quic_transport_parameters``, or where the decoder rejects it (:issue:`2514`).
Decryption is a separate question and is not needed to make the record structure
legible, in the same way :class:`ESP <pcapkit.protocols.internet.esp.protocol.ESP>`
parses without keys.

**Done** in 1.9.0: reassembling the TLS records of a TCP stream, a record split
across segments included (:issue:`2938`), via
:class:`~pcapkit.foundation.reassembly.tls.reassembly.TLS`. ``reassembly=['tls']``
opts in, on every engine with a TCP adapter, and
:func:`~pcapkit.foundation.analysis.tls.tls_record` decodes each record. In the
frame itself a split record stays :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

**Done** for SSLv2 too (draft-hickman-netscape-ssl-00, :issue:`2457`):
:class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2` shares
:class:`~pcapkit.protocols.application.ssl.protocol.SSL` by name only, since its 2- or
3-octet record header carries no content type and no ``0x03xx`` version. No port
binds it: on TCP port 443, TLS offers it a segment whose first record TLS
rejects, and adopts the parse only when that record is a complete
``CLIENT-HELLO`` or ``SERVER-HELLO``, keeping anything else
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`. A whole record after the first is a
further layer, the previous record's payload (:issue:`2567`), with the exceptions
:mod:`pcapkit.protocols.application.sslv2.protocol` lists. Among them, a record with a
``RECORD-LENGTH`` of ``0`` is :class:`~pcapkit.protocols.misc.raw.protocol.Raw` together
with everything after it, and :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`
bounds how many are dissected. :ref:`protocol-family-ssl` gives how ``id()`` and
``alias`` tell the family's members apart.

**Done: reassembling a handshake message DTLS has fragmented across several
records** (:rfc:`6347#section-4.2.3`, :issue:`2440`), via
:class:`~pcapkit.foundation.reassembly.dtls.reassembly.DTLS`, keyed on the UDP
4-tuple and the epoch. ``reassembly=['dtls']`` opts in, on the default engine
alone, which feeds it through the ``dtls_reassembly`` adapters of
:mod:`pcapkit.toolkit.pcap` and :mod:`pcapkit.toolkit.pcapng`, and
:func:`~pcapkit.foundation.analysis.dtls.dtls_handshake` decodes each
reassembled message, of any length (:issue:`2496`). In the frame itself every
fragment's body stays that one fragment's raw octets -- see
:attr:`DTLSHandshake.is_fragmented <pcapkit.protocols.application.dtls.data.DTLSHandshake.is_fragmented>`.
An unfragmented message is unaffected either way.

**Done** in 1.11.0: NGAP over DTLS over SCTP (PPID 66,
:class:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier`),
asked for in `discussion #251
<https://github.com/JarryShaw/PyPCAPKit/discussions/251>`__, and the other
payloads SCTP carries over DTLS (:rfc:`6083`, :issue:`2971`).
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
maps the PPIDs IANA registers for a protocol over DTLS over SCTP, 47 and 66 to 69,
to :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`, and PPID 60 to
:class:`~pcapkit.protocols.application.ngap.protocol.NGAP`. A cleartext record, a
handshake included, decodes as it does over UDP, and a protected one keeps its
content as ciphertext, so no PPID 66 payload is read as NGAP.

Registered, but Not Dissected
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A gap easy to miss, because nothing announces it. The
:doc:`/pcapkit/const/reg` enumerations are complete, but only a small part of
each is bound to a dissector; everything else resolves to
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, so the capture parses without
complaint and yields nothing useful.

* :class:`~pcapkit.const.reg.linktype.LinkType` --
  ``NULL``, ``ETHERNET``, ``PPP``, ``PPP_HDLC``, ``PPP_ETHER``, ``ATM_RFC1483``,
  ``IEEE802_11``, ``FRELAY``, ``LOOP``, ``LINUX_SLL``, ``IEEE802_11_RADIOTAP``,
  ``MPLS``, ``IPV4``, ``IPV6`` and ``LINUX_SLL2``, declared identically
  in :class:`~pcapkit.protocols.misc.pcap.frame.protocol.Frame` and
  :class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG`, which also read ``RAW`` as
  ``IPV4`` or ``IPV6`` by its version nibble.
* :class:`~pcapkit.const.reg.transtype.TransType` -- the values in
  :attr:`Internet.__proto__
  <pcapkit.protocols.internet.internet.Internet.__proto__>`.
* :class:`~pcapkit.const.reg.ethertype.EtherType` -- the values in
  :attr:`Link.__proto__ <pcapkit.protocols.link.link.Link.__proto__>`: ARP,
  RARP, IPv4, IPv6, IPX, PPP, both MPLS EtherTypes, both PPPoE stages, both VLAN tags and EAPOL.
  Handing Transparent Ethernet Bridging, ``0x6558``, and IP protocol 143 on to
  Ethernet is :issue:`3111`.
* :class:`~pcapkit.const.llc.lsap.LSAP` -- the values in :attr:`LLC.__proto__
  <pcapkit.protocols.link.llc.protocol.LLC.__proto__>`: ``0x42`` to STP and ``0xAA``
  to SNAP, each as DSAP and SSAP both. Behind SNAP, the OUI ``00-00-00`` hands its
  protocol identifier on as an EtherType, and any other OUI's is looked up with
  it in :attr:`SNAP.__pid__ <pcapkit.protocols.link.snap.protocol.SNAP.__pid__>`,
  which binds Cisco's ``00-00-0C`` and PID ``0x2000`` to
  :class:`~pcapkit.protocols.application.cdp.protocol.CDP` (:issue:`3986`); any
  other pair is :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.
* :class:`~pcapkit.const.ppp.protocol.Protocol` -- the values in :attr:`PPP.__proto__
  <pcapkit.protocols.link.ppp.protocol.PPP.__proto__>`: IPv4, IPv6, IPX, MPLS,
  EAP, CDP (``0x0207``) and NTCIP's T2 (``0x00C1``), and Multi-Link (``0x003D``),
  whose fragment holding a whole packet reads as PPP (:issue:`2978`). Its control
  protocols are read as PPP's own control packets.
* :class:`~pcapkit.const.reg.apptype.apptype.AppType` -- the ports bound in
  :attr:`TCP.__proto__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>` and
  :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`, out of
  a registry carrying every IANA service name: TCP 20 to FTP-DATA, 21 to FTP, 22
  to SSH, 25 and 587 to SMTP, 110 to POP3, 119 to NNTP, 143 to IMAP, 179 to BGP,
  443 to TLS and 1883 to MQTT, ports 53 to DNS and 80 and 8080 to HTTP on both TCP
  and UDP, and UDP 67 and 68 to DHCP, 123 to NTP, 161 and 162 to SNMP, 520 to RIP,
  521 to RIPng, 546 and 547 to DHCPv6, 1701 to L2TP, 1812, 1813 and 3799 to
  RADIUS, and 5684 to DTLS. :attr:`UDP.__dstport__
  <pcapkit.protocols.transport.udp.protocol.UDP.__dstport__>`, looked up first,
  binds destination port 6635 to MPLS whatever the source port, which
  :rfc:`7510#section-3` gives to entropy; under :envvar:`PCAPKIT_MIMIC`
  ``wireshark``, both UDP registries are looked up as one, by the lower port
  unless only the higher is bound.
  Demultiplexing UDP 4500 into ESP, IKE and NAT-keepalive is :issue:`3124`.
  :attr:`DCCP.__proto__
  <pcapkit.protocols.transport.dccp.protocol.DCCP.__proto__>`, keyed by the same
  registry, binds no port, so every DCCP payload is
  :class:`~pcapkit.protocols.misc.raw.protocol.Raw` until something calls
  :func:`~pcapkit.foundation.registry.protocols.transport.register_dccp`; binding
  its syslog-tls and avt-profile ports is :issue:`2999`.
* :class:`~pcapkit.const.linux.arphrd.ARPHRD` -- the values in :attr:`LinuxSLL.__proto__
  <pcapkit.protocols.link.linux_sll.protocol.LinuxSLL.__proto__>` (:issue:`2510`), each an
  ``arphrd_type`` neither Linux cooked-capture header reads as an EtherType
  (:issue:`2460`): ``NETLINK``, ``IPGRE``, ``IP6GRE``, ``FRAD`` and
  ``IEEE80211_RADIOTAP``. Behind radiotap,
  :class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11` dissects the MAC header
  (:issue:`2575`), the body of a data frame carrying an MSDU as
  :class:`~pcapkit.protocols.link.llc.protocol.LLC` (:issue:`2936`), and that of an
  unprotected management frame by its subtype, with its information elements
  (:issue:`2975`); any other frame body stays
  :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.
* :class:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier`
  -- the values in :attr:`SCTP.__proto__
  <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`: those of the 3GPP
  and O-RAN application protocols to the members of
  :class:`~pcapkit.protocols.application.ap.protocol.AP`, PPID 60 to
  :class:`~pcapkit.protocols.application.ngap.protocol.NGAP` among them
  (:issue:`3012`); 9, 11, 12, 15 to 17 and 21 to 23 to the RFC-specified payload
  protocols, and 63 to HTTP (:issue:`3010`); and the over-DTLS PPIDs, 47 and 66 to
  69, to :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`. Every other
  DATA chunk payload is :class:`~pcapkit.protocols.misc.raw.protocol.Raw` until
  something calls
  :func:`~pcapkit.foundation.registry.protocols.transport.register_sctp`. The PPIDs
  a document formats are planned: DTLS's key management messages, 4242
  (:issue:`2989`), the SIGTRAN adaptation layers (:issue:`3016`), Diameter
  (:issue:`3019`), WebRTC's data channels (:issue:`3015`), the 3GPP application
  protocols |pycrate|_ does not ship (:issue:`3018`) and ITU-T signalling
  (:issue:`3021`). `Not Planned`_ lists the rest.

How much of each registry is bound is measurable:

.. code-block:: shell

   python -c "from pcapkit.protocols.internet.internet import Internet; \
              from pcapkit.const.reg.transtype import TransType; \
              print(len(Internet.__proto__), len(list(TransType)))"

Most of those want a dissector written, and are the protocols listed above.
Some wanted only a table entry, because the dissector was already there:

* **Done.** :class:`~pcapkit.protocols.application.ospf.protocol.OSPF` is bound at
  :class:`~pcapkit.const.reg.transtype.TransType` 89 (``OSPFIGP``) and
  :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2`, through the
  :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` family base, at UDP port 1701,
  and :meth:`~pcapkit.protocols.protocol.Protocol.index_member` returns those
  members, ``TransType.OSPFIGP`` and ``UDP.l2tp``, whose :class:`int`, 89 and 1701,
  is :meth:`~pcapkit.protocols.protocol.Protocol.__index__`
  (:ref:`registry-protocol-index`).
* **Done.** :class:`~pcapkit.protocols.application.ftp_data.protocol.FTP_DATA` is bound at TCP
  port 20 (IANA ``ftp-data``). It is a thin
  :class:`~pcapkit.protocols.misc.raw.protocol.Raw` subclass, so this buys the payload a
  *name* rather than a parse -- which is the right answer for a data channel
  carrying an arbitrary file.
* **Done.** HTTP is additionally bound on 8080 (IANA ``http-alt``, "HTTP
  Alternate (see port 80)") on both TCP and UDP. TCP 443 (IANA ``https``) is
  bound to :class:`~pcapkit.protocols.application.tls.protocol.TLS` and UDP 5684 (IANA
  ``coaps``) to :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`. 8443
  is unbound: IANA registers it as ``pcsync-https``, not as an HTTP alternate, so
  binding it to HTTP would feed a TLS record to an HTTP parser. Binding TCP 8443
  to TLS, and leaving UDP 8443 unbound, is :issue:`3017`, as the owner ruled on
  :issue:`2805`; binding TLS to the other TCP ports IANA registers as over TLS, and
  HTTP to 5985 and 11371, is :issue:`3126`.
* **Done.** The service VLAN tag identifier (S-Tag), ``0x88A8``, is bound to
  :class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag`, and the customer tag ``0x8100``
  to :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag`. Both subclass the abstract
  :class:`~pcapkit.protocols.link.vlan.protocol.VLAN`, which carries the shared tag
  layout; the split exists so that a Q-in-Q frame's two tags stay distinct in
  the parsed output.
* **Done.** :class:`~pcapkit.const.reg.linktype.LinkType` ``NULL`` and ``LOOP`` are bound to
  :class:`~pcapkit.protocols.link.loopback.protocol.Loopback`, which reads the four-octet
  address family word and hands 2 to IPv4 and 24, 28 or 30 to IPv6
  (:issue:`1574`). ``RAW`` has no binding of its own: its bare IPv4 or IPv6 is
  dispatched by the version nibble of the first octet (:issue:`1502`). Neither
  ``NULL`` nor ``RAW`` stands in for an unknown link type: the toolkit raises for
  a link-layer name it cannot resolve rather than defaulting to :attr:`LinkType.NULL
  <pcapkit.const.reg.linktype.LinkType.NULL>`.

Follow-ups to the bindings above:

* **Done** in 1.12.0. :class:`~pcapkit.const.reg.transtype.TransType` 115
  (``L2TP``), which references :rfc:`3931`'s L2TPv3 over IP, is bound to
  :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3` itself, as no version
  nibble opens the message there (:issue:`2976`). UDP port 1701 is bound to the
  :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` family base, which reads the
  version nibble: ``1``, or ``9`` under L2F's ``C`` flag, selects
  :class:`~pcapkit.protocols.link.l2f.protocol.L2F` [:rfc:`2341`], a separate
  protocol rather than an earlier L2TP (:issue:`3011`), ``2``
  :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` and ``3``
  :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`.
* The :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` family lives under
  :mod:`pcapkit.protocols.link` and so reports ``layer == 'Link'``, although it
  is carried inside UDP. That is deliberate: a tunnelling protocol is placed by what
  it carries (:ref:`protocol-layer-placement`). It is inert for layer-limited
  extraction, since IPv4 and IPv6 terminate an ``internet`` extraction before it
  is reached.
* **Done.** :attr:`TCP.__proto__
  <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>` and :attr:`UDP.__proto__
  <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>` both point their HTTP ports at
  the version-identifying proxy :class:`pcapkit.protocols.application.http.protocol.HTTP`
  rather than at :class:`pcapkit.protocols.application.httpv1.protocol.HTTPv1`, so a
  segment's HTTP version is decided by its payload rather than asserted by its
  port number. That depends on the proxy identifying the version positively
  instead of guessing, since a guess path is wrong on non-HTTP input.

**Done.** ICMP (1), IGMP (2), DCCP (33), GRE (47) and ICMPv6 (58) -- the IP
protocol numbers most likely to be met in a real capture -- are all implemented
and bound.

Planned for 2.x
~~~~~~~~~~~~~~~

Planned for the minor releases after 2.0.0, as ruled on :issue:`3106`. Their
issues are not filed yet. Each line names a protocol and where it binds. ERSPAN,
Ethernet CFM, the quoted invoking packet and the 802.11 protected-frame headers each
need a ruling before they are filed. An EtherType marked IEEE is assigned by the
IEEE but missing from IANA's list, which
:class:`~pcapkit.const.reg.ethertype.EtherType` follows. Every one of them waits on
crawling the IEEE Registration Authority's list as a second source, as the owner
ruled on :issue:`3106`, which is :issue:`3132`.

**Next**:

* Link Layer:

  * CAPWAP's header, DTLS preamble and data channel -- UDP ports 5246 and 5247
  * Enhanced GRE -- GRE version 1, at IP protocol 47
  * ERSPAN types I to III -- GRE protocol types IEEE 0x88BE and 0x22EB
  * Ethernet Configuration Testing Protocol -- EtherType 0x9000
  * IEEE 802.11 protected-frame headers -- the frame control's Protected bit
  * MAC Control PAUSE and PFC -- EtherType 0x8808
  * MACsec's SecTAG -- EtherType 0x88E5
  * MPLS in UDP with DTLS -- UDP port 6636
  * Netlink, SCTP and PPP-with-direction captures -- LinkTypes 253, 248 and 204
  * NFLOG -- LinkType 239
  * pflog -- LinkType 117

* Internet Layer:

  * The invoking packet quoted in ICMP errors -- ICMPv4 types 3, 4, 5, 11 and 12,
    and ICMPv6 types 1 to 4

* Transport Layer:

  * GRE in UDP -- UDP ports 4754 and 4755

* Application Layer:

  * DCE/RPC's connection-oriented and connectionless PDUs -- TCP and UDP port
    135, and SMB named pipes
  * EIGRP -- IP protocol 88
  * HSRP version 1 -- UDP port 1985
  * IPFIX -- TCP and UDP port 4739, with NetFlow v9 as a class bound to no port
  * IS-IS -- NLPID 0x83 behind LLC SAP 0xFE and FRAD, and EtherType 0x22F4
  * LDAP at ``msft-gc`` -- TCP port 3268
  * LDP -- TCP and UDP port 646
  * NFSv3, MOUNT and NLM -- ONC RPC programs 100003, 100005 and 100021
  * PIM version 2 -- IP protocol 103
  * PTP (IEEE 1588) -- EtherType 0x88F7, and UDP ports 319 and 320
  * RTSP -- TCP ports 554 and 8554
  * STUN and TURN -- TCP and UDP port 3478
  * TACACS+ -- TCP port 49
  * TFTP with options -- UDP port 69
  * TPKT, X.224 class 0 and RDP's negotiation -- TCP ports 102 and 3389

**On demand**:

* Link Layer:

  * CAPWAP's control message elements -- UDP port 5246
  * Cisco HDLC and SLARP -- LinkTypes 104 and 112
  * EFM OAM -- Slow Protocols subtype 3, at EtherType 0x8809
  * Endace ERF -- LinkType 197
  * EPON's preamble and 802.3br's mPacket -- LinkTypes 259 and 274
  * EtherIP -- IP protocol 97
  * Ethernet CFM -- EtherType IEEE 0x8902
  * Linux Classical IP over ATM and SunATM captures -- LinkTypes 106 and 123
  * MVRP and MMRP -- EtherTypes 0x88F5 and 0x88F6
  * Netlink's route and netfilter payloads -- Netlink protocols 0 and 12
  * NSH -- EtherType 0x894F and IP protocol 145
  * OpenVPN -- TCP and UDP port 1194
  * PBB's I-TAG -- EtherType 0x88E7
  * PKTAP, enc and IPNET capture headers -- LinkTypes 258, 109 and 226
  * Prism, AVS and PPI capture headers -- LinkTypes 119, 163 and 192
  * Teredo -- UDP port 3544
  * Token Ring -- LinkType 6
  * VXLAN-GPE -- UDP port 4790

* Internet Layer:

  * HIP and ESP in UDP -- UDP port 10500

* Transport Layer:

  * UDP-Lite -- IP protocol 136

* Application Layer:

  * CoAP -- TCP and UDP port 5683
  * HTTP/2's HPACK -- the HEADERS, PUSH_PROMISE and CONTINUATION frames
  * Mobile IPv4 registration -- UDP port 434
  * MPLS LSP Ping -- UDP port 3503
  * OpenFlow -- TCP port 6653
  * PCP and NAT-PMP -- UDP ports 5350 and 5351
  * PPTP's control connection -- TCP port 1723
  * RFB -- TCP port 5900
  * RMCP, ASF and IPMI over LAN -- UDP ports 623 and 664
  * RPKI to Router -- TCP port 323
  * sFlow v5 -- UDP port 6343
  * SLPv2 -- TCP and UDP port 427
  * SOCKS 4 and 5 -- TCP port 1080
  * TWAMP and STAMP -- TCP and UDP port 862

**On demand, by domain**. A protocol with no registered identifier is listed as
such. Vendor-proprietary protocols with no public specification, and vendor- or
tool-internal link types, stay out, as work with no specification is ``wontfix``
(:issue:`2805`).

* Automotive:

  * AUTOSAR's DLT -- no registered identifier
  * AUTOSAR's PDU transport -- no registered identifier
  * AUTOSAR's SecOC -- no registered identifier
  * CAN and CAN FD -- LinkType 227
  * CCP -- no registered identifier, above CAN
  * DoIP -- TCP and UDP port 13400
  * FlexRay -- LinkType 210
  * GeoNetworking -- EtherType 0x8947
  * ISO-TP -- no registered identifier, above CAN
  * KWP2000 -- no registered identifier, above CAN
  * LIN -- LinkType 212
  * OBD-II -- no registered identifier, above CAN
  * SOME/IP -- no registered identifier
  * UDS -- no registered identifier, above ISO-TP and DoIP
  * WAVE's WSMP -- EtherType IEEE 0x88DC
  * XCP -- no registered identifier

* Broadcast and media:

  * ATSC ALP -- LinkType 289
  * DSM-CC -- no registered identifier, inside MPEG-2 TS
  * DVB IPDC -- no registered identifier, inside MPEG-2 TS
  * GigE Vision's GVCP -- UDP port 3956
  * HiQnet -- TCP and UDP port 3804
  * IEEE 1722 AVTP -- EtherType IEEE 0x22F0
  * IEEE 802.1CB's R-TAG -- EtherType IEEE 0xF1C1
  * IEEE 802.1Q's MSRP -- EtherType IEEE 0x22EA
  * MMS -- TCP port 1755
  * MPEG-2 TS -- LinkType 243
  * RTMP -- TCP port 1935, IANA's ``macromedia-fcs``
  * SAP -- UDP port 9875
  * VITA 49 -- UDP port 4991

* Cable and broadband access:

  * ANCP -- TCP port 6068
  * DOCSIS -- LinkTypes 143 and 273
  * PacketCable's COPS -- TCP port 2126

* Databases:

  * Firebird -- TCP port 3050
  * memcached -- TCP and UDP port 11211
  * MongoDB -- TCP port 27017
  * MySQL -- TCP port 3306
  * PostgreSQL -- TCP port 5432
  * Redis -- TCP port 6379
  * TDS -- TCP port 1433

* Developer tools and frameworks:

  * Bazaar -- TCP port 4155
  * CVS's pserver -- TCP port 2401
  * distcc -- TCP port 3632
  * Erlang's EPMD -- TCP port 4369
  * Gearman -- TCP port 4730
  * git -- TCP port 9418
  * HiSLIP -- TCP port 4880
  * Java RMI -- TCP port 1099
  * LeCroy VICP -- TCP port 1861
  * .NET Message Framing -- no registered identifier
  * .NET Remoting -- no registered identifier
  * Performance Co-Pilot -- TCP port 44321
  * RTPS (DDS) -- UDP ports 7400 and 7401
  * rsync -- TCP port 873
  * SANE -- TCP port 6566
  * TCPROS -- no registered identifier
  * Zabbix -- TCP ports 10050 and 10051

* DTN, space, MANET, aviation and amateur radio:

  * AODV -- UDP port 654
  * ASTERIX -- no registered identifier
  * AX.25 -- LinkTypes 3 and 202, and IP protocol 93
  * BPQ -- EtherType 0x08FF, outside IANA's list
  * Bundle Protocol -- UDP port 4556, and over TCPCL
  * DLEP -- TCP and UDP port 854
  * DMP -- UDP port 5031
  * DSR -- IP protocol 48
  * GMPLS LMP -- UDP port 701
  * LTP -- UDP port 1113
  * OLSR -- UDP port 698
  * PacketBB -- UDP port 269
  * STANAG 4607 -- no registered identifier
  * STANAG 5066 -- TCP port 5066
  * TCPCL -- TCP port 4556

* GTP, PFCP and the 3GPP core, under the |pycrate|_ rule above:

  * A21 -- UDP port 23272, IANA's ``s102``
  * CBSP -- TCP port 48049
  * DECT -- no registered identifier
  * eCPRI -- EtherType IEEE 0xAEFE
  * GPRS LLC -- LinkType 169
  * GSM Um -- LinkType 217, inside GSMTAP
  * GSMTAP -- UDP port 4729, and LinkTypes 217 and 218
  * GTP' -- TCP and UDP port 3386
  * GTP-U -- UDP port 2152
  * GTPv1-C -- UDP port 2123
  * GTPv2-C -- UDP port 2123
  * IPDR/SP -- TCP port 4737
  * OMA ILP -- TCP port 7276
  * OMA ULP -- TCP port 7275
  * PFCP -- UDP port 8805
  * ROHC -- IP protocol 142 and EtherType IEEE 0x22F1
  * SGsAP -- SCTP port 29118
  * WAP's WSP -- UDP port 9200, and 9201 over WTP
  * WAP's WTLS -- UDP ports 9202 and 9203
  * WAP's WTP -- UDP port 9201
  * WiMAX's ASN control plane -- UDP port 2231

* Industrial and fieldbus:

  * ARCNET -- LinkTypes 7 and 129
  * BACnet/IP -- UDP port 47808
  * C12.22 -- TCP and UDP port 1153
  * CNIP -- TCP and UDP ports 1628 and 1629
  * DLMS/COSEM -- TCP and UDP port 4059
  * DNP3 -- TCP and UDP port 20000
  * EtherCAT -- EtherType IEEE 0x88A4
  * EtherNet/IP -- TCP port 44818, and UDP ports 2222 and 44818
  * EtherNet/IP's DLR -- EtherType 0x80E1
  * FOUNDATION Fieldbus HSE -- TCP and UDP ports 1089 to 1091
  * HART-IP -- TCP and UDP port 5094
  * HSR -- EtherType IEEE 0x892F
  * IEC 60870-5-104 -- TCP port 2404
  * IEC 61850's GOOSE -- EtherType IEEE 0x88B8
  * IEC 61850's Sampled Values -- EtherType IEEE 0x88BA
  * KNXnet/IP -- TCP and UDP port 3671
  * LLRP -- TCP port 5084
  * Modbus -- TCP port 502
  * OPC UA -- TCP port 4840
  * POWERLINK -- EtherType IEEE 0x88AB
  * PRP -- EtherType IEEE 0x88FB for its supervision frames
  * PROFINET -- EtherType IEEE 0x8892
  * SERCOS III -- EtherType IEEE 0x88CD
  * TRDP -- UDP ports 17224 and 17225
  * TTEthernet -- no registered identifier

* IoT and IEEE 802.15.4:

  * 6LoWPAN -- EtherType 0xA0ED, and above IEEE 802.15.4
  * AllJoyn -- TCP and UDP port 9955
  * Bluetooth's ATT -- no registered identifier, above L2CAP
  * Bluetooth's BR/EDR baseband -- LinkType 255
  * Bluetooth's HCI -- LinkTypes 187 and 201
  * Bluetooth's L2CAP -- no registered identifier, above HCI and the LE link layer
  * Bluetooth's LE link layer -- LinkTypes 251, 256 and 272
  * Bluetooth's Linux monitor -- LinkType 254
  * Bluetooth's SMP -- no registered identifier, above L2CAP
  * DECT NR+ -- LinkTypes 301 and 304
  * IEEE 802.15.4 -- LinkTypes 195, 215, 230 and 283
  * IrDA -- LinkType 144
  * LoRaTap -- LinkType 270
  * LoRaWAN -- no registered identifier, above LoRaTap
  * MQTT-SN -- no registered identifier
  * Thread's MLE -- UDP port 19788
  * UWB's UCI -- LinkType 299
  * Wi-SUN -- no registered identifier, above IEEE 802.15.4
  * ZEP -- UDP port 17754
  * ZigBee -- no registered identifier, above IEEE 802.15.4

* ITU-T and telephony signalling, beyond :issue:`3021`:

  * BIT-EMU -- IP protocol 147
  * CESoETH -- EtherType IEEE 0x88D8
  * DPNSS -- no registered identifier
  * ESMC -- Slow Protocols subtype 10, at EtherType 0x8809
  * GFP -- LinkTypes 170 and 171
  * H.501 -- TCP and UDP port 2099, IANA's ``h2250-annex-g``
  * IAX2 -- UDP port 4569
  * LAPB -- LinkType 207
  * MEF's E-LMI -- EtherType IEEE 0x88EE
  * MGCP -- UDP ports 2427 and 2727
  * MIKEY -- UDP port 2269
  * MRCPv2 -- no registered identifier
  * MSRP (:rfc:`4975`) -- TCP port 2855
  * MTP2 -- LinkTypes 139 and 140
  * MTP3 -- LinkType 141
  * SCCP -- LinkType 142
  * SDH -- no registered identifier
  * SigComp -- no registered identifier
  * V5's envelope function -- no registered identifier
  * X.25 -- no registered identifier, above LAPB and XOT
  * XOT -- TCP port 1998

* Legacy application protocols:

  * ACAP -- TCP port 674 (:rfc:`2244`)
  * AgentX -- TCP port 705 (:rfc:`2741`)
  * BEEP -- no registered identifier (:rfc:`3080`, :rfc:`3081`)
  * CMP over TCP -- TCP port 829 (:rfc:`2510`)
  * COPS -- TCP port 3288 (:rfc:`2748`)
  * DHCP failover -- TCP port 647 (:rfc:`8156`, and draft-ietf-dhc-failover-12 for
    DHCPv4)
  * Finger -- TCP port 79 (:rfc:`1288`)
  * Gopher -- TCP port 70 (:rfc:`1436`)
  * Handle System resolution, which DOI uses -- TCP and UDP port 2641
    (:rfc:`3652`)
  * IAPP -- UDP port 3517 (IEEE 802.11F)
  * ICAP -- TCP port 1344 (:rfc:`3507`)
  * ICP -- UDP port 3130 (:rfc:`2186`)
  * Kerberos version 4 -- UDP port 750 (Project Athena's Kerberos V4 specification)
  * KINK -- TCP and UDP port 910 (:rfc:`4430`)
  * LPD -- TCP port 515 (:rfc:`1179`)
  * RELOAD -- no registered identifier (:rfc:`6940`)
  * rexec -- TCP port 512 (4.2BSD's rexecd)
  * rlogin -- TCP port 513 (:rfc:`1282`)
  * rsh -- TCP port 514 (4.2BSD's rshd)
  * RSIP -- TCP and UDP port 4555 (:rfc:`3103`)
  * rwho -- UDP port 513 (4.2BSD's rwhod)
  * SASP -- TCP port 3860 (:rfc:`4678`)
  * SMUX -- TCP port 199 (:rfc:`1227`)
  * SPDY -- no registered identifier (draft-mbelshe-httpbis-spdy-00)
  * TACACS -- UDP port 49 (:rfc:`1492`)
  * Time -- TCP and UDP port 37 (:rfc:`868`)
  * TSP -- TCP and UDP port 3653 (:rfc:`5572`)
  * Whois -- TCP port 43 (:rfc:`3912`)
  * X11 -- TCP ports 6000 to 6063 (the X Window System Protocol)
  * XDMCP -- UDP port 177 (the X Display Manager Control Protocol)
  * Z39.50 -- TCP port 210 (ANSI/NISO Z39.50)

* Legacy non-IP stacks:

  * AARP -- EtherType 0x80F3
  * AFP over DSI -- TCP port 548
  * AppleTalk's DDP -- EtherType 0x809B
  * Apple IP over FireWire -- LinkType 138
  * Banyan VINES -- EtherType 0x0BAD
  * CLNP -- LLC SAP 0xFE and IP protocol 80
  * COTP -- IP protocol 29
  * DEC LAT -- EtherType 0x6004
  * DEC LANBridge spanning tree -- EtherType 0x8038
  * DECnet Phase IV -- EtherType 0x6003
  * DLSw -- TCP ports 2065 and 2067
  * ES-IS -- LLC SAP 0xFE
  * IBM RPL -- LLC SAP 0xFC
  * IBM SNA -- EtherType 0x80D5
  * IPX in UDP -- UDP port 213
  * LocalTalk -- LinkType 114
  * NetBEUI -- LLC SAP 0xF0
  * NetWare's NCP -- TCP port 524
  * XNS IDP -- EtherType 0x0600

* Medical:

  * DICOM -- TCP ports 104 and 11112
  * HL7 over MLLP -- TCP port 2575

* Messaging:

  * AIM's OSCAR -- TCP port 5190
  * AMQP -- TCP port 5672
  * Delivery Optimization -- TCP port 7680
  * DirectPlay -- TCP and UDP port 47624
  * Gnutella -- TCP and UDP port 6346
  * IRC -- TCP ports 194 and 6667
  * PTP/IP -- TCP port 15740

* Non-network buses and host interfaces:

  * D-Bus -- LinkType 231
  * DisplayPort AUX -- LinkType 275
  * DVB-CI -- LinkType 235
  * ETW -- LinkTypes 290 and 305
  * I2C -- LinkType 209
  * IPMI's HPM.2 -- LinkType 260
  * ISO 14443 -- LinkType 264
  * MA-USB -- no registered identifier
  * MDB -- LinkType 300
  * MUX27010 -- LinkType 236
  * NC-SI -- EtherType IEEE 0x88F8
  * SDLC -- LinkType 268
  * USB -- LinkTypes 186, 189, 220, 249, 266, 288 and 293 to 295
  * vsock -- LinkType 271

* Storage and HPC fabrics:

  * 9P -- TCP port 564
  * AFS's Rx -- UDP ports 7000 to 7009
  * ATA over Ethernet -- EtherType IEEE 0x88A2
  * FCoE -- EtherType IEEE 0x8906
  * FIP -- EtherType IEEE 0x8914
  * Fibre Channel -- LinkTypes 224 and 225
  * HyperSCSI -- EtherType IEEE 0x889A
  * InfiniBand -- LinkType 247
  * IP over Fibre Channel -- LinkType 122
  * IPoIB -- LinkType 242
  * iSNS -- TCP port 3205
  * NBD -- TCP port 10809
  * NDMP -- TCP port 10000
  * NVMe/TCP -- TCP port 4420
  * RoCE -- EtherType IEEE 0x8915 and UDP port 4791

* Tunnelling, routing and rarely seen L2 to L4:

  * AMT -- UDP port 2268 (:rfc:`7450`)
  * AYIYA -- UDP port 5072 (draft-massar-v6ops-ayiya)
  * Babel -- UDP port 6696 (:rfc:`8966`)
  * BIER -- EtherType IEEE 0xAB37, and above MPLS, with no UDP port (:rfc:`8296`)
  * ForCES IFE -- EtherType IEEE 0xED3E (:rfc:`8013`)
  * IEEE 802.1BR's E-Tag -- EtherType IEEE 0x893F (IEEE 802.1BR)
  * IEEE 802.1Qbg's ECP -- EtherType 0x8940 (IEEE 802.1Qbg)
  * IEEE 802.21's MIH -- EtherType 0x8917 (IEEE 802.21)
  * IEEE 802a's OUI-extended EtherType -- EtherType 0x88B7 (IEEE 802a)
  * IEEE 1905.1 -- EtherType IEEE 0x893A (IEEE 1905.1)
  * IPComp -- IP protocol 108 (:rfc:`3173`)
  * LISP -- UDP ports 4341 and 4342 (:rfc:`9300`, :rfc:`9301`)
  * MSDP -- TCP port 639 (:rfc:`3618`)
  * PCEP -- TCP port 4189 (:rfc:`5440`)
  * PGM -- IP protocol 113 (:rfc:`3208`)
  * PSP -- no registered identifier, as UDP port 1000 is IANA's ``cadlock2``
    (Google's PSP Architecture Specification)
  * SCTP over UDP -- UDP port 9899 (:rfc:`6951`)
  * TIPC -- EtherType IEEE 0x88CA (the TIPC protocol specification)
  * TRILL -- EtherType 0x22F3 (:rfc:`6325`)
  * TRILL's RBridge Channel -- EtherType 0x8946 (:rfc:`7178`)
  * WireGuard -- no registered identifier, as UDP port 51820 is unassigned (the
    WireGuard whitepaper)

* Windows security tokens and DCE/RPC interfaces, which SMB (:issue:`3121`) keeps
  as octets:

  * DCOM -- no registered identifier, a DCE/RPC interface (MS-DCOM)
  * DRSR -- no registered identifier, a DCE/RPC interface (MS-DRSR)
  * EPM -- the DCE/RPC interface at TCP and UDP port 135 (MS-RPCE)
  * GSS-API's initial context token -- no registered identifier, inside SMB, HTTP
    and others (:rfc:`2743`)
  * MS-PAC -- no registered identifier, inside Kerberos's authorization data
    (MS-PAC)
  * NEGOEX -- no registered identifier, inside SPNEGO (MS-NEGOEX)
  * NRPC -- no registered identifier, a DCE/RPC interface (MS-NRPC)
  * NTLM -- no registered identifier, a token inside SMB, HTTP and others (MS-NLMP)
  * SAMR -- no registered identifier, a DCE/RPC interface (MS-SAMR)
  * SPNEGO -- no registered identifier, a token inside SMB, HTTP and others
    (:rfc:`4178`)
  * SRVSVC -- no registered identifier, a DCE/RPC interface (MS-SRVS)
  * WKSSVC -- no registered identifier, a DCE/RPC interface (MS-WKST)

PCAPNG Support
--------------

**Done.** The builtin default engine parses PCAP-NG files;
:class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG` implements the format, with its
block and option enumerations under :doc:`/pcapkit/const/pcapng`. This closes
:issue:`35`. :class:`~pcapkit.dumpkit.pcapng.PCAPNGIO` writes the format, as the
``pcapng`` output of an extraction and of a flow tracer (:issue:`2835`).

Maybe Even Faster?
------------------

**Partly done.** A measured benchmark exists, and acting on it cut extraction
time on a 1117-frame HTTP capture by about 46% with byte-identical output. The
profiling found these wrong on the hot path, none of them the ones the thread
predicted:

* character-set detection was uncached, and accounted for 30% of an HTTP
  extraction -- 3011 :func:`chardet.detect` calls over 163 distinct
  bytestrings;
* every field of every protocol was copied through the generic
  :func:`copy.copy` machinery, 63207 times per extraction;
* :attr:`Field.length <pcapkit.corekit.fields.field.FieldBase.length>` recomputes
  :func:`struct.calcsize` on each read and was read two to four times per field;
* :class:`~pcapkit.protocols.schema.Schema`'s ``__setattr__`` re-entered
  itself once per field assigned.

Predictions the profiling **contradicted**, recorded so nobody spends time on
them again: :class:`~pcapkit.corekit.infoclass.Info` construction -- the usual
suspect -- is 0.0% of its own cost and 4.4% of a parse, and the logging
integration is 0.03% even in the heaviest shape, since every call site is a lazy
``%s``. The IO-batching idea the thread proposed was never the bottleneck.

The larger costs lie outside the parse path:

* **Done.** A flow tracer keeps each flow's output file open between its frames,
  up to :data:`~pcapkit.utilities.config.TRACE_OPEN_FILE_LIMIT` files, rather
  than reopening it for every frame in :class:`~pcapkit.dumpkit.pcap.PCAPIO`'s
  ``__call__`` (:issue:`2815`). Nor does the dumper rebuild a whole
  :class:`~pcapkit.protocols.misc.pcap.frame.protocol.Frame` to obtain bytes it
  already holds; dropping that re-dissection was about 82% of the cost of a
  flow-traced extraction by itself.
* **Done.** IPv4 reassembly reports fragmented datagrams only, so a capture with
  no fragments produces no datagram (:issue:`2961`); a
  whole datagram still releases the buffer its BUFID names. Nor is a datagram's
  payload parsed until it is wanted: :attr:`Datagram.packet
  <pcapkit.foundation.reassembly.ip.data.Datagram.packet>` is a
  :class:`~pcapkit.foundation.reassembly.data.Deferred` parsed on first
  read, rather than running
  :meth:`~pcapkit.protocols.protocol.Protocol.analyze` eagerly on each one,
  measured at 86% of the IP-reassembly cost plus a 133 ms garbage-collection
  bill.
* **Done.** :class:`~pcapkit.corekit.fields.collections.OptionField` reads only
  the base schema's type field to choose the option schema, rather than unpacking
  the whole base schema and throwing it away. Unpacking it parsed every option
  twice -- 2274 schema unpacks for 1137 options, the pre-parse always discarded,
  about 15% of a PCAP-NG extraction.

A trap for anyone benchmarking this library: timing several capture shapes in one
process inflates them by up to 73%, so each shape wants its own interpreter.

Recursive Dissection, With a Depth Limit
----------------------------------------

**Decided, open to revisit.** Each layer dissects the next from inside
its own parse, so dissecting a frame recurses once per layer, at 9 to 12 Python
frames a layer. Without a bound, deep nesting -- IP in IP, stacked 802.1Q tags,
long chains of IPv6 extension headers -- exhausts the recursion limit and leaves the
rest of the frame raw, silently, at a depth that varies with the interpreter and
the caller's stack (:issue:`1604`, :issue:`1610`).

Recursion stays, with a counted bound:
:data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT` caps a frame at 64 layers by
default, and :data:`~pcapkit.utilities.config.EXTENSION_HEADER_LIMIT` caps one
chain of extension headers at 32 by default. Past either, the rest stays
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, with one
:exc:`~pcapkit.utilities.warnings.ProtocolWarning`. Raising
:func:`sys.setrecursionlimit` instead was rejected: it is process-wide, and the
cut-off would still move with the caller's stack. The bound fits with room to
spare, but not unlimited room. Under :program:`pytest` at the default limit of
1,000, the costliest 64-layer frame needs a limit of 834 on Python 3.11 and 756
on 3.14. That frame is IPv4 carrying a chain of 32 extension headers, then IPv4
in IPv4 carrying 28 more, then TCP.

An iterative model would need no such bound: a loop that dissects one layer and
takes the next from it. It changes how every protocol hands over its payload,
so it is a design of its own, and it ships alone in a major release, as ruled on
:issue:`2805`. Its issue is not filed yet.

Logging Integration
-------------------

**Done.** :mod:`pcapkit.utilities.logging` provides:

- a **logger hierarchy** rooted at ``pcapkit``, with every module logging
  through its own child obtained from
  :func:`~pcapkit.utilities.logging.get_logger`, so that a subtree such as
  ``pcapkit.foundation.registry`` can be silenced independently of
  ``pcapkit.foundation.extraction``;
- **library-safe defaults** -- importing :mod:`pcapkit` attaches only a
  :class:`logging.NullHandler` and sets no level, leaving the destination and
  verbosity to the application. :envvar:`PCAPKIT_DEVMODE` bootstraps a
  :obj:`sys.stderr` handler at :data:`logging.DEBUG`;
- a **runtime configuration API** --
  :func:`~pcapkit.utilities.logging.configure`,
  :func:`~pcapkit.utilities.logging.reset` and
  :func:`~pcapkit.utilities.logging.ensure_output` -- rather than a single
  environment variable read once at import;
- **levels chosen deliberately**. Registration bookkeeping across
  :mod:`pcapkit.foundation.registry` logs at ``debug`` rather than ``info``,
  since a library announcing its own registry entries is not news to its
  consumer;
- **debug coverage of the extraction path** -- extractor construction,
  engine selection and fallback, frame counts, cleanup, reassembly and
  flow-tracing setup -- so that ``DEBUG`` explains what PyPCAPKit did with a
  file without descending into per-field parsing.

See :doc:`/pcapkit/utilities/logging` for the configuration recipes, including
the one-line restore of :obj:`sys.stderr` output.

New Engines
-----------

**Done, for both candidates.** ``engine='pypcapfile'`` selects
:class:`pcapkit.foundation.engines.pypcapfile.PyPCAPFile` and
``engine='pypcap'`` selects :class:`pcapkit.foundation.engines.pypcap.PyPCAP`;
each has a matching :mod:`pcapkit.toolkit` module
(:mod:`pcapkit.toolkit.pypcapfile`, :mod:`pcapkit.toolkit.pypcap`), a
``pyproject.toml`` extra (``PyPCAPFile`` and ``PyPCAP``, neither of which
``all`` includes -- ``all`` carries core addons only, and ``PyPCAP`` also has
the installability problem below), docs
under :doc:`/pcapkit/foundation/engines/index`, and tests under
``tests/foundation/engines/`` and ``tests/toolkit/``. Like every third-party
engine, both are best effort: they need not match the ``default`` engine, and
protocol rules belong in the ``default`` engine only (:issue:`1687`).

Neither library, though, is usable straight from PyPI on a current Python, and
both of the following are worth knowing before reaching for them:

* **pypcapfile** -- the released 0.12.0 imports the ``imp`` module, removed in
  Python 3.12. Precisely, ``pcapfile/linklayer.py`` imports it at module scope
  and ``pcapfile.savefile`` imports ``linklayer``, so while a bare
  ``import pcapfile`` still succeeds on 3.12+, the modules the engine
  actually needs raise :exc:`ModuleNotFoundError`. Upstream ``master`` (0.12.1,
  unreleased) has fixed this, and that is what the engine was verified against.
  The extra therefore installs it below Python 3.12 alone; on 3.12 or newer the
  engine rules itself out and the default engine runs, with an
  :class:`~pcapkit.utilities.warnings.EngineWarning`.
* **pypcap** -- the 1.3.0 sdist (the only distribution; there has been no wheel
  since Python 2.7) ships a ``pcap.c`` pre-generated by Cython 0.29.32 and
  compiles it verbatim -- its :file:`setup.py` never invokes Cython. That
  generated C does not compile against the Python 3.12+ C API, and the cause is
  three independent CPython removals rather than one: ``ob_digit`` and
  ``PyThreadState.curexc_traceback`` went in 3.12, ``_PyLong_AsByteArray``
  gained a sixth parameter in 3.13, and ``PyDictObject.ma_version_tag`` went in
  3.14. **The ceiling is therefore Python 3.11**, measured: given
  :program:`libpcap`, the shipped ``pcap.c`` builds unchanged on 3.10 and 3.11
  and fails on 3.12 and 3.14. Regenerating it needs Cython **3.0+** -- no
  0.29.x release, including the last, emits 3.12-compatible C.

  Separately, its :file:`setup.py` consults neither ``CFLAGS``/``LDFLAGS`` nor
  :program:`pkg-config`; it searches a fixed prefix list (:file:`/usr`,
  ``sys.prefix``, :file:`/opt/libpcap*`, :file:`../libpcap*`,
  :file:`../wpdpack*`, the macOS SDKs). ``/opt/homebrew`` is absent from that
  list, and Homebrew's ``libpcap`` is ``keg_only :provided_by_macos`` so it is
  never symlinked into a searched prefix either -- meaning
  ``brew install libpcap`` on the arm64 macOS runners would **not** have fixed
  the original failure, on either count. It builds once :program:`libpcap` is
  visible under ``sys.prefix`` *and* the interpreter is 3.11 or older.

  That is a packaging problem upstream rather than an engine problem -- and
  upstream is unmaintained, with no code commit since the 1.3.0 release and its
  Python 3.12 issue (`pynetwork/pypcap#116
  <https://github.com/pynetwork/pypcap/issues/116>`__) open. It does mean
  ``pip install pypcapkit[PyPCAP]`` can fail to build. Since there is no wheel to fall back on, the extra is kept **out of**
  ``all``: otherwise ``pip install pypcapkit[all]`` would demand a compiler and
  the libpcap development files from every user, and from the docs build and the
  lint job, which install ``.[all,dev]``.

  That is solved, though not by changing the ``PyPCAP`` extra. `pcap-ct
  <https://pypi.org/project/pcap-ct/>`__ re-implements the ``pypcap`` API in pure
  Python over :mod:`ctypes`, and it is wired up as a **separate engine**,
  :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT`, selected with
  ``engine='pcap_ct'`` and installed with ``pip install pypcapkit[PCAP_CT]``. It
  works on every supported interpreter, verified on 3.10 and 3.14.

  A separate engine rather than a second backend because the two are **mutually
  exclusive**: both distributions own the import name |pcap|_, and with both
  installed ``pcap-ct`` wins the import while upstream's extension module is
  shadowed and unreachable. Each engine detects which backend it actually got and
  says so, rather than one ``engine=`` string silently meaning two different
  implementations.

  Caveats remain. Both distributions are beta releases, and ``pcap-ct``
  targets the ``pypcap`` 1.2.3 API -- within what this engine uses, but worth
  knowing. And despite the `libpcap <https://pypi.org/project/libpcap/>`__ wheel
  bundling prebuilt binaries, a runtime ``libpcap`` shared library is still
  required: that wheel's published configuration sets ``LIBPCAP = None``, which
  sends the loader to ``find_library("pcap")``. No compiler and no
  :file:`pcap.h` are needed; a ``libpcap.so.1`` is.

Both engines support less than the ``default`` engine does, deliberately:
`pypcap`_ performs no protocol dissection, so it disables reassembly *and* flow
tracing; `pypcapfile`_ has no IPv6 or SCTP decoder, so it disables IPv6 and SCTP
reassembly and SCTP flow tracing while keeping IPv4, TCP and TLS reassembly, and
it disables DTLS and UDP reassembly, which read :mod:`pcapkit`'s own DTLS layer and
UDP options. Each gap
is announced through an :class:`~pcapkit.utilities.warnings.AttributeWarning` or
an outright exception rather than by silently returning nothing, save that
`pypcapfile`_ leaves TCP or UDP behind a VLAN tag, in a tunnel or behind an
extension header (an IPv6 one, or AH in IPv4) out of TCP reassembly and TCP or UDP
flow tracing, IPv4 behind a VLAN tag out of IPv4 reassembly and IP flow tracing,
and IPv6 out of UDP and IP flow tracing, without a warning --
:doc:`/pcapkit/foundation/engines/index` tabulates them, and `Not Planned`_ gives
each gap's issue.

Adding a further engine does not mean adding handler methods to
:class:`~pcapkit.foundation.extraction.Extractor`, as the thread describes. A new engine subclasses
:class:`pcapkit.foundation.engines.engine.Engine` and implements just
:meth:`~pcapkit.foundation.engines.engine.EngineBase.run`
and :meth:`~pcapkit.foundation.engines.engine.EngineBase.read_frame`; passing the
``engine`` class keyword registers it. See :doc:`/ext` for a worked example. What does
still apply is the unified auxiliary tools in :mod:`pcapkit.toolkit`, where
each engine has a matching module.

Test Cases
----------

**Largely done.** There is a systematic test suite under ``tests/``, and it runs
in CI against Python 3.11 through 3.15, per
``.github/workflows/unit-tests.yml``, and against the end-of-life
:ref:`KTLO <ktlo-tier>` tier on legs whose failures block nothing, which run where the tree's
``requires-python`` admits them and are skipped by name where it does not.
The module count is measurable:

.. code-block:: shell

   find tests -name 'test_*.py' | wc -l

The suite is split by what a test needs rather than by what it covers, and
``tests/_tiers.py`` enforces the split. The **unit** tier may read only
captures committed to the repository; the **fixture-dependent** tier -- which
is ``tests/integration/`` together with every ``*_runtime.py`` and
``*_regression.py`` module -- may also read the generated sample captures.
Those samples are not tracked in git, so
``examples/generators/make_samples.py`` (``make samples``) rebuilds them from
source, and the tier guard raises rather than letting a unit-tier module
quietly depend on a file that may not exist.

**Done** in 1.10.0: the protocols and the registered-but-unhandled type codes
listed above have no tests of their own, as they have no implementation, so
``tests/protocols/undissected/`` pins what each of them reaches, and a test
fails as one gains a handler (:issue:`3008`).

The original ask also included **shipping the suite**. ``tests`` is excluded from
the wheel by ``[tool.setuptools.packages.find]`` in ``pyproject.toml``; the sdist
does carry every module, so a distribution packager building from source has
them. Nor could the suite run from an installed package: the generated sample
captures are not shipped, and ``tests/_tiers.py`` resolves paths from a
repository root that an installed package does not have. Shipping it in the
wheel, runnable from an install, is :issue:`3022`, as the owner ruled on
:issue:`2805`.

.. note::

   A ``format='plist'`` report reads back through :func:`plistlib.load`:
   ``dictdumper``'s ``PLIST`` writer writes each ``<date>`` to whole seconds, which
   :mod:`plistlib` reads (`JarryShaw/DictDumper#122
   <https://github.com/JarryShaw/DictDumper/issues/122>`__). The exact value stays in
   the sibling field every timestamp already has, such as ``time_epoch``.
   ``PlistRoundTripTests.test_plist_report_round_trips_through_plistlib``, in
   ``tests/integration/test_output_formats.py``, checks the round trip (:issue:`1448`).

Reassembly Beyond IP and TCP
----------------------------

**Partly done.**
:doc:`/pcapkit/foundation/reassembly/index` covers IPv4, IPv6, TCP, SCTP user
messages, UDP datagrams split across FRAG options, and the DTLS handshake messages
and TLS records `DTLS`_ above describes.
IPv4 and IPv6 share the :rfc:`791` procedure, except that a fragment overlapping
another abandons an IPv6 datagram, as :rfc:`8200#section-4.5` requires, where IPv4
overwrites the octets it overlaps (:issue:`2547`). TCP uses the :rfc:`815`
hole-descriptor algorithm, which does handle out-of-order and overlapping
segments.

**Done** in 1.9.0: reassembling an SCTP user message split across DATA chunks
(:rfc:`9260#section-6.9`) or I-DATA chunks (:rfc:`8260#section-2.2.3`)
(:issue:`2935`), via :class:`~pcapkit.foundation.reassembly.sctp.reassembly.SCTP`,
keyed on the ports and verification tag. ``reassembly=['sctp']`` opts in, and
:func:`~pcapkit.foundation.analysis.sctp.sctp_message` dispatches each message's
user data on its PPID. The frame itself dispatches a packet's first DATA or
I-DATA chunk on its PPID as though it were a whole PDU, so a registered upper
layer can be handed part of a message, and no other chunk of a bundle;
dispatching every whole message is :issue:`2993`.

**Done** in 1.10.0: SCTP reassembly on the ``dpkt`` and ``scapy`` engines, through
adapters reading each engine's own chunks
(:issue:`3188`), and flow tracing beyond TCP, below (:issue:`2956`). **Done** in
1.11.0: SCTP associations traced as flows, below (:issue:`3198`).

**Done** in 1.13.0: reassembling a UDP datagram split across FRAG options
(:rfc:`9868#section-11.4`, :issue:`4438`), via
:class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP`, keyed on the addresses,
the ports and the FRAG's Identification, on the ``default`` engine alone.
``reassembly=['udp']`` opts in, and
:func:`~pcapkit.foundation.analysis.udp.udp_datagram` decodes each datagram.

A further protocol costs one class plus one adapter per engine: a reassembler
registered in :attr:`Extractor.__reassembly__
<pcapkit.foundation.extraction.Extractor.__reassembly__>` is enabled by name, made
by :meth:`~pcapkit.foundation.extraction.Extractor.make_reassembly`, held by
:class:`~pcapkit.foundation.reassembly.ReassemblyManager` and fed through each
engine's adapter in :attr:`EngineBase.__reassembly__
<pcapkit.foundation.engines.engine.EngineBase.__reassembly__>` (:issue:`2814`).

Smaller items in the same subsystem:

* **Flow tracing covers TCP, UDP, IP and SCTP**:
  :attr:`Extractor.__traceflow__
  <pcapkit.foundation.extraction.Extractor.__traceflow__>` registers
  :class:`~pcapkit.foundation.traceflow.tcp.traceflow.TCP`,
  :class:`~pcapkit.foundation.traceflow.udp.traceflow.UDP`,
  :class:`~pcapkit.foundation.traceflow.ip.traceflow.IP` (:issue:`2956`) and
  :class:`~pcapkit.foundation.traceflow.sctp.traceflow.SCTP` (:issue:`3198`). Any
  registered tracer named in ``traceflow`` is made and fed, through each engine's
  adapter in :attr:`EngineBase.__traceflow__
  <pcapkit.foundation.engines.engine.EngineBase.__traceflow__>`, and
  :class:`~pcapkit.foundation.traceflow.TraceFlowManager` holds the enabled
  tracers by name (:issue:`2843`). UDP and IP have no connection to end, so their
  flows end at the end of the capture or, given a ``timeout``, once idle that
  long on the capture's clock. An SCTP flow is an association, found by its
  Verification Tags rather than its addresses, since a multi-homed endpoint sends
  from several (:rfc:`9260#section-6.4`); it ends on a packet bundling an ABORT or
  a SHUTDOWN COMPLETE chunk, or as UDP's does.

  Each treats both directions of a conversation as one flow.
  :meth:`TraceFlow.make_bufid
  <pcapkit.foundation.traceflow.traceflow.TraceFlow.make_bufid>` orders the two
  endpoints canonically, so both halves of a conversation reduce to one buffer
  ID, one label and one output file, and
  :class:`~pcapkit.foundation.traceflow.tcp.data.Index` reports ``forward`` and
  ``reverse`` alongside ``index`` so per-direction ordering stays recoverable.
  This is the default; ``bidirectional=False``, on
  :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow` or in the
  :class:`~pcapkit.foundation.options.TraceFlowOptions` that
  :class:`~pcapkit.foundation.extraction.Extractor`,
  :func:`~pcapkit.interface.core.extract` and
  :func:`~pcapkit.interface.misc.follow_tcp_stream` take as ``traceflow``,
  selects per-direction flows instead.

  What ends a bidirectional flow is worth stating, because the obvious answer is
  wrong. A teardown -- a FIN from each endpoint, or a RST from either -- is
  *recorded* but does not finalise the flow: the four-way close of
  :rfc:`9293#section-3.6` is FIN, ACK, FIN, ACK, so the final acknowledgement
  arrives after the second FIN, and finalising on that FIN drops the ACK from the
  flow and lets it open a fresh buffer under the same canonical buffer ID -- which
  a later connection reusing those endpoints then merges into. Duplicates of that
  ACK defeat any rule that tries to name the last packet of the exchange. So the
  flow is finalised only by proof that nothing more can arrive: a new connection's
  SYN on the same endpoints, or the end of the capture, via
  :meth:`TraceFlow.finish
  <pcapkit.foundation.traceflow.traceflow.TraceFlow.finish>` -- or, given a
  ``timeout``, once it has been idle that long on the capture's clock
  (:issue:`2956`). Distinguishing that SYN from the peer's SYN-ACK is what the
  recorded teardown is for.

  **Done** in 1.10.0: a capture that *starts* in the middle of a connection, sees
  no teardown, and then has its endpoints reused opens a new flow for the new
  connection (:issue:`2962`). The rule is Wireshark's: a SYN opens a new flow where
  its sequence number differs from its direction's base, or after a FIN-ACK or a
  RST, so a retransmitted SYN and a simultaneous open (:rfc:`9293#section-3.5`)
  stay in their flow, as :meth:`TCP._supersedes
  <pcapkit.foundation.traceflow.tcp.traceflow.TCP._supersedes>` sets out.

  **The application layer is wired into flow tracing** as well. Of the ways
  of buffering a traced payload, the tracer **delegates to**
  :class:`~pcapkit.foundation.reassembly.tcp.reassembly.TCP` rather than growing a
  per-direction payload buffer of its own. A buffer that concatenated payloads in
  capture order would be silently wrong on the first retransmission or reordered
  segment, where the :rfc:`815` hole-descriptor algorithm already in the
  reassembler is not -- so
  :class:`~pcapkit.foundation.traceflow.tcp.data.Packet` carries the segment
  fields (``seq``, ``ack``, ``header``, ``payload``) that reassembler needs, and
  the tracer hands each traced segment straight to it.

  :attr:`Index.packet <pcapkit.foundation.traceflow.tcp.data.Index.packet>` then
  holds the reassembled datagrams, one per direction and acknowledgement number
  (:class:`~pcapkit.foundation.traceflow.tcp.traceflow.TCP` says why), and
  postpones twice: reading it is what flushes the flow's reassembler, and each
  datagram's own
  :attr:`~pcapkit.foundation.reassembly.tcp.data.Datagram.packet` is parsed later
  still, through the same
  :class:`~pcapkit.foundation.reassembly.data.Deferred` arrangement the
  reassembly side uses. It is **opt-in** -- ``analyze=True``, on
  :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow` or in
  :class:`~pcapkit.foundation.options.TraceFlowOptions` -- because buffering every
  traced payload is a cost tracing does not otherwise pay, and tracing's
  per-packet cost is something this package has deliberately driven down. SCTP's
  tracer feeds its DATA and I-DATA chunks to
  :class:`~pcapkit.foundation.reassembly.sctp.reassembly.SCTP` the same way, so
  its :attr:`Index.packet <pcapkit.foundation.traceflow.sctp.data.Index.packet>`
  holds each flow's user messages. UDP's tracer takes ``analyze=True`` as well,
  and parses each datagram's payload on its first read, as a datagram is a whole
  message with nothing to reassemble; IP's ignores it with a warning. It is
  unavailable on the ``pyshark`` engine, which reports dissected fields rather
  than the octets behind them, and which for the same reason has no reassembly
  adapter at all; asking for it there warns and falls back.
* **Timing a partial datagram out** is implemented.
  :meth:`Reassembly.expire
  <pcapkit.foundation.reassembly.reassembly.Reassembly.expire>` abandons a
  buffer whose first-arriving fragment is older than
  :attr:`~pcapkit.foundation.reassembly.reassembly.Reassembly.timeout`
  seconds, and the buffer models carry the timestamp that makes it possible.

  The clock is the **capture's own timestamps**, not the host's: an offline
  parser has no other notion of time passing, and keying on
  :func:`time.time` would make the same file reassemble differently on every
  run. An extraction advances every enabled reassembler to each frame's
  timestamp through :meth:`Reassembly.advance
  <pcapkit.foundation.reassembly.reassembly.Reassembly.advance>` before feeding
  it the frame (:issue:`2814`), so a stalled buffer is reported as
  :attr:`~pcapkit.foundation.reassembly.data.Completion.TIMEOUT` once any later
  frame passes its deadline, whatever that frame's protocol. A reassembler fed by
  hand sees only the packets handed to it, so a buffer none follows is reported
  as :attr:`~pcapkit.foundation.reassembly.data.Completion.PARTIAL` at the end
  of the capture.

  On the numbers: the 15 seconds :rfc:`791` names is that RFC's *initial* timer
  setting, a lower bound which
  ``TIMER <- MAX(TIMER,TTL)`` then raises toward the 4.25-minute TTL ceiling --
  not a deadline. :rfc:`1122#section-3.3.2` supersedes the scheme outright
  ("The reassembly timeout value SHOULD be a fixed value, not set from the
  remaining TTL... between 60 seconds and 120 seconds"), so IPv4 uses 60
  seconds, agreeing with the 60 :rfc:`8200#section-4.5` mandates for IPv6, and
  UDP's FRAG reassembly 120, the most :rfc:`9868#section-11.4` recommends.
  **TCP, DTLS, SCTP and TLS are left with no timeout at all**, since no
  specification gives their reassembly a deadline, and an idle TCP connection is
  ordinary rather than pathological; ``timeout`` enables one on request.

  The memory motive is met: an in-flight IP datagram identifier holds a buffer
  that grows with the fragments it holds (:issue:`2957`), for at most the
  timeout's worth of capture time rather than for the life of the
  :class:`~pcapkit.foundation.extraction.Extractor`. :rfc:`8200#section-4.5` and
  :rfc:`1122#section-3.3.2` also want an ICMP Time Exceeded sent on expiry when
  the offset-zero fragment has been received; a parser sends nothing, so the
  condition is only reported in the log record.

Reassembly is also unavailable on some engines rather than merely slower, which
is worth knowing before benchmarking against them: ``pyshark``, ``pypcap`` and
``pcap_ct`` disable it entirely, ``pypcapfile`` disables IPv6, DTLS, SCTP and UDP
reassembly, and the ``dpkt`` and ``scapy`` engines disable DTLS and UDP reassembly.
:doc:`/pcapkit/foundation/engines/index` tabulates that.

Checksum and Integrity Verification
-----------------------------------

**Done**: the one's-complement checksums, CALIPSO's and L2F's CRC-16, the CRC32c
of SCTP and of UDP's APC option, and the cryptographic checks of ESP, HIP, AH and
the Segment Routing Header's HMAC TLV, within the limits below. IPX's checksum
is `Not Planned`_.

These protocols parse a checksum or CRC field —
:class:`~pcapkit.protocols.link.gre.protocol.GRE`,
:class:`~pcapkit.protocols.internet.hip.protocol.HIP`,
:class:`~pcapkit.protocols.internet.hopopt.protocol.HOPOPT`,
:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4`,
:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6`,
:class:`~pcapkit.protocols.internet.igmp.protocol.IGMP`,
:class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4`,
:class:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts`,
:class:`~pcapkit.protocols.internet.ipx.protocol.IPX`,
:class:`~pcapkit.protocols.internet.mh.protocol.MH`,
:class:`~pcapkit.protocols.internet.shim6.protocol.Shim6`,
:class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11`,
:class:`~pcapkit.protocols.link.l2f.protocol.L2F`,
:class:`~pcapkit.protocols.application.cdp.protocol.CDP`,
:class:`~pcapkit.protocols.application.ospf.protocol.OSPF`,
:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP`,
:class:`~pcapkit.protocols.transport.dccp.protocol.DCCP`,
:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`,
:class:`~pcapkit.protocols.transport.tcp.protocol.TCP` and
:class:`~pcapkit.protocols.transport.udp.protocol.UDP` — and SCTP checks whether
the value is *right*, recording ``checksum_status`` through
:func:`~pcapkit.corekit.checksum.crc.verify_sctp` (:issue:`3949`).
IPv4, OSPF, TCP, UDP and DCCP check it too, as do ICMP, ICMPv6, IGMP, GRE, MH and
HIP, as the one's-complement half below describes, and HOPOPT and IPv6-Opts check
the CALIPSO option's CRC-16 (:rfc:`5570#section-5.1.7`) through
:mod:`pcapkit.corekit.checksum.crc`, computing it for a construction that leaves it
out (:issue:`2970`). **Done** in 1.12.0: L2F checks its Checksum, the FCS-16 of
:rfc:`1662` Appendix C, through :func:`~pcapkit.corekit.checksum.crc.crc16`
(:issue:`3011`). **Done** in 1.13.0: Shim6, RSVP and CDP check theirs
(:issue:`3982`, :issue:`2985`, :issue:`3546`), SCTP records its CRC32c as a
``checksum_status`` (:issue:`3949`), OSPFv3 checks its own over the IPv6
pseudo-header (:issue:`3950`), and UDP the OCS and APC options of :rfc:`9868`
(:issue:`4332`, :issue:`4437`). IPX and IEEE 802.11 record the field and
never question it.
IPX's checksum is unused in practice, and its check is `Not Planned`_; 802.11's
FCS is read as ``fcs`` where radiotap announces it (:issue:`2975`).

**These are different problems and they want separating**, because only one
of them is cryptographic and the distinction decides what is actually hard.

**The one's-complement Internet checksum**, which covers IPv4's header, TCP, UDP
and its OCS option, DCCP, ICMP/ICMPv6, IGMP, GRE, OSPF, MH, HIP, Shim6, RSVP and CDP,
needs no cryptography: it is
sixteen-bit addition with end-around carry. The hard part is the **IP
pseudo-header**: the TCP, UDP, DCCP, ICMPv6, MH, HIP and OSPFv3 checksums cover
source and destination addresses, the protocol number and the payload length, all of which
live in the *enclosing* layer, so verification is a structural question about
:class:`~pcapkit.protocols.protocol.Protocol` rather than an arithmetic one.
SCTP has no such dependency: :rfc:`9260#section-6.8` defines its CRC32c over the
common header and chunks with the checksum field zeroed and **no pseudo-header**,
so the SCTP packet alone verifies it. Its CRC32c is a hand-rolled lookup table in
:mod:`pcapkit.corekit.checksum.crc`, which UDP's APC option shares, not a library
call, so it is no precedent for a dependency either.

**The cryptographic integrity checks** are where the |cryptography|_
dependency — introduced for ESP — genuinely buys something new.
:class:`~pcapkit.protocols.internet.esp.protocol.ESP` **verifies its ICV** when a
Security Association is supplied, and deliberately reports a failure rather than
raising, so a forged packet still parses and says so.

**Done** in 1.9.0 (:issue:`2939`): :class:`~pcapkit.protocols.internet.hip.protocol.HIP`
verifies its ``HIP_MAC``, ``HIP_MAC_2``, ``HIP_SIGNATURE`` and ``HIP_SIGNATURE_2``
parameters with keys supplied through :mod:`pcapkit.corekit.context`, as a
:class:`~pcapkit.protocols.internet.hip.protocol.HIPContext`, in the shape ESP
established, and records a
:class:`~pcapkit.protocols.internet.hip.protocol.HIPAuthStatus` as each one's
``hmac_status`` or ``signature_status``. **Done** in 1.10.0: its ``RVS_HMAC``
and ``RELAY_HMAC`` parameters are verified the same way (:issue:`3187`).
:doc:`/pcapkit/protocols/internet/hip` gives the algorithms a signature can use.

**Done** in 1.11.0: :class:`~pcapkit.protocols.internet.ah.protocol.AH` verifies
its ICV given an :class:`~pcapkit.protocols.internet.ah.protocol.AHContext`, in the
shape ESP established, over the enclosing IP header's immutable fields as the
receiver sees them (:rfc:`4302#section-3.3.3`, :issue:`2965`), with the integrity
algorithms ESP shares from :mod:`pcapkit.corekit.ipsec`. The ICV is verified, never
computed. **Done** in 1.12.0: ``AUTH_AES_*_GMAC`` as well, whose ICV field carries
an 8-octet IV ahead of the 16-octet tag (:rfc:`4543` §4, :issue:`3652`);
:doc:`/pcapkit/protocols/internet/ah` gives the rest. **Done** in 1.13.0: a
Segment Routing Header's HMAC TLV is verified against the keys an
:class:`~pcapkit.protocols.internet.ipv6_route.protocol.SRHContext` holds, recording
an :class:`~pcapkit.protocols.internet.ipv6_route.protocol.SRHAuthStatus` as its
``hmac_status`` (:rfc:`8754#section-2.1.2`, :issue:`3748`). RSVP's INTEGRITY,
RIPv2's cryptographic authentication and OSPFv2's AuType 2 and 3 digests are read, not
verified.

The policy questions this raised have all been settled by the repo
owner, and each lands on a precedent the library already has:

* **Verification is opt-in.** Checksumming every packet costs real time on a
  large capture, and `Maybe Even Faster?`_ above is a standing concern, so it is
  a flag rather than unconditional behaviour.
* **A wrong checksum is a warning, not a hard failure, and the outcome is
  recorded on the protocol class.** The warning is a
  :class:`~pcapkit.utilities.warnings.ChecksumWarning`, a
  :class:`~pcapkit.utilities.warnings.ProtocolWarning` of its own so a filter can
  silence it alone (:issue:`2470`), and the recording has an
  exact precedent in :class:`~pcapkit.protocols.internet.esp.protocol.ESPStatus`: an
  enumeration of outcomes carried on the parsed result, so a caller can ask
  after the fact rather than having to have been capturing warnings at the
  time. That distinction matters — a warning is for the human watching, and the
  recorded status is for the program. Note ESP's enum also has a member for "the
  expected state for a capture taken without keys, and is **not** an error",
  which is the shape the offload case below wants.
* **The IP pseudo-header gets a pseudo-protocol class.** Rather than giving a
  parsed protocol a back-reference to its parent, the pseudo-header becomes a
  first-class thing in its own right, defined once for the IP family and used by
  **both** the parsing and the constructing path. That is the better answer:
  a back-reference only helps verification, while a pseudo-header class is also
  what the construction side needs in order to *emit* a correct checksum, and
  the two paths then share one definition instead of agreeing by coincidence.

**Checksum offload** was left to implementation, being about wording rather than
design. A capture taken on the sending host routinely holds checksums the NIC
had not computed, zero or garbage on the wire, so the status has to say *not
computed* distinctly from *wrong*, or it cries wolf on the commonest capture
there is. It is ``NOT_COMPUTED`` below, spelled after
:class:`~pcapkit.protocols.internet.esp.protocol.ESPStatus`'s ``NO_SA``.

**The one's-complement half is done** for every protocol whose checksum is
one's-complement (:issue:`2470`, :issue:`2472` to :issue:`2475`, :issue:`2489`,
:issue:`2618`, :issue:`2813`), on
:class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo`
(:issue:`2471`) and :mod:`pcapkit.corekit.checksum.internet`, settled as
below: the toggles by the owner on :issue:`2471`, the rest at implementation,
as the offload question above asked; the owner accepted the toggles and the
offload heuristic on :issue:`2470`.

* **Every checksum path is togglable, and verifying and computing default apart.** Parsing
  verifies only under :envvar:`PCAPKIT_CHECKSUM_VERIFY`, off by default;
  construction computes a checksum the caller leaves out unless
  :envvar:`PCAPKIT_CHECKSUM_COMPUTE` turns it off.
* **The toggle is an environment variable**, with a per-call override only where
  a caller needs one. A checksum given to ``make()`` is written as given, which is
  what keeps a rebuild byte for byte; there is no
  :class:`~pcapkit.foundation.extraction.Extractor` or per-instance parameter.
* **The IP layer owns the pseudo-header.** :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4`
  and :class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6` verify their upper layer's
  checksum once parsed, and compute it for an upper layer constructed as their
  payload; ``make()`` of TCP, UDP, DCCP, ICMPv6, MH, HIP and OSPFv3 also takes the
  ``pseudo`` itself. MH's, ICMPv6's and OSPFv3's checksums are defined over IPv6
  alone, so over IPv4 each is
  :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`, but
  ICMPv6's and OSPFv3's under ``PCAPKIT_MIMIC=wireshark``, which sums the IPv4
  addresses (:issue:`4160`, :issue:`4175`).
* **Offload is** :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NOT_COMPUTED`,
  modelled on ``NO_SA``: a zero IPv4 or TCP checksum, or a TCP or UDP one holding
  the pseudo-header's sum alone, as Linux offload leaves it, never warns. So does
  a zero UDP checksum over IPv4 (:rfc:`768`), but not over IPv6, where it is
  mandatory (:rfc:`8200#section-8.1`), and a zero RSVP checksum, which
  :rfc:`2205#section-3.1.1` reads as none sent.
* **A fragment is**
  :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`,
  atomic ones aside: TCP, UDP, ICMP, ICMPv6 and IGMP checksums cover all of the
  datagram's data, which it carries part of. OSPF's Packet Length says what its
  checksum covers, so it is verified when the fragment holds that much, and
  :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`
  otherwise.
* **IGMP covers the whole IP payload in every version, and GRE its header and
  payload only when** ``C`` **is set** (:rfc:`2236#section-2.5`,
  :rfc:`3376#section-4.1.2`, :rfc:`2784#section-2.5`). The IGMPv1 rule follows
  :rfc:`2236`, which updates :rfc:`1112`'s 8-octet one. A GRE header with ``C``
  clear is :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NOT_COMPUTED`,
  and ``make()`` computes one when ``checksum_present`` asks without giving it
  (:issue:`2618`). Neither GRE nor the Linux cooked-capture header carries a
  length, so a GRE message the capture cut short there is
  :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED` by the
  original length its PCAP record or PCAP-NG packet block states (:issue:`2653`);
  behind IPv4 or IPv6, by the payload length they state (:issue:`2649`). An IPv4
  Total Length of 0 states none, so behind one, and through an AH after it, GRE,
  ICMP and IGMP go by the original length as well (:issue:`2689`). A GRE or IGMP
  header the data ends inside is
  :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED` too
  (:issue:`2689`). Each of these cuts is recorded on the message's own header, so
  the message rebuilt on its own reads
  :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED` as well, an
  ICMP one included (:issue:`2711`).
* **DCCP covers what its Checksum Coverage gives** (:rfc:`4340#section-9.2`), over
  a pseudo-header that carries the whole packet's length, as TCP's does, so a
  fragment is
  :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`
  too. A coverage running past the packet, which the RFC forbids and has the
  receiver ignore, is
  :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.INVALID` and
  warns. Linux, until it dropped DCCP in 6.16, never sent one: its
  ``dccp_csum_outgoing`` wrote a CsCov of 0 wherever the coverage reached the
  end of the packet, and ``make()`` does the same when it computes the
  checksum. No value is
  :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NOT_COMPUTED`:
  DCCP has no checksum to leave out, and Linux computed it in software rather
  than offloading it. Settled at implementation (:issue:`2489`).

Deterministic Construction Arguments
------------------------------------

**Done** in 1.6.0 (:issue:`2594`): a ``make()`` call's argument list is
deterministic.

**Done** in 1.8.0 (:issue:`2840`): a protocol parses with
:meth:`~pcapkit.protocols.protocol.Protocol.from_file` and builds with
:meth:`~pcapkit.protocols.protocol.Protocol.from_fields`, each taking a closed
keyword set (:ref:`public-signatures`), and calling the class does either
(:issue:`3081`).

Further proposals for the construction workflow go under this heading.

Inferring a namespace from the caller's frame, for a conventional
four-argument group -- ``X``, ``X_default``, ``X_namespace`` and
``X_reversed`` -- leaves a call's contract invisible from its signature:
knowing what a bare string resolves against means knowing the convention and
trusting that every call site follows it exactly. :issue:`2356` and
:issue:`2394` are that inference failing, the first because an argument's own
default is ``None``, leaving nothing to anchor a namespace to, the second
because the name is a loop variable over a *list* parameter, which an
``isinstance(value, str)`` check on the arguments cannot see. Naming the enum
at each affected call site fixes an instance and leaves the mechanism as
fragile as it is.

So no ``make()`` infers a member from a string, ruled in review of :pr:`2593`
(:issue:`2489`): a field holding an enumeration takes the member or an
``int``, resolved with the enumeration's
:meth:`~pcapkit.corekit.enum.EnumLookup.get`. That settles a call's contract
at the signature, the way :func:`~pcapkit.corekit.infoclass.info_final` and
:func:`~pcapkit.protocols.schema.schema_final` settle a constructor's
keyword set once at class-definition time, and
:attr:`~pcapkit.protocols.protocol.Protocol.__own_make_keywords__`
(:issue:`2286`) which keywords a ``make()`` override owns. The pieces:

* :meth:`~pcapkit.protocols.protocol.Protocol._make_index` takes the value, the
  enumeration and the field's width, and returns what ``get`` resolves. A
  name, a :obj:`bool` for a field wider than one bit, and a code the field
  cannot carry raise :exc:`~pcapkit.utilities.exceptions.ProtocolError`, so
  every caller gets the range check :issue:`2617` asks for, with no masking.
  An option, a sub-option or a chunk given as a ``(code, arguments)`` pair
  resolves its code the same way.
* The ``X_default``, ``X_namespace`` and ``X_reversed`` keywords are removed
  in 1.6.0 with no deprecation period and no shim, ruled on :issue:`2594`;
  each class that shipped them records them under ``versionremoved``.
* The public wrapper is :meth:`Protocol.resolve_index
  <pcapkit.protocols.protocol.Protocol.resolve_index>`, which takes the group
  explicitly -- name, default, namespace, reversed -- so a caller holding a
  bare string resolves it first and passes the result to ``make()``. It is a
  static method every protocol inherits, beside
  :meth:`~pcapkit.protocols.protocol.Protocol.decode` and
  :meth:`~pcapkit.protocols.protocol.Protocol.unquote`, rather than a module of
  its own, since it serves ``make()`` alone.

The trade-off: the docs and the examples relied on a bare string for these
fields, so the change breaks every ``make()`` call site that relies on the
inference. That is why it is one change across :file:`pcapkit/protocols/`: it
removes the root cause of the :issue:`2356`/:issue:`2394` family rather than
leaving its next instance to be found and patched.

Not Planned
-----------

Asked for, and closed as ``wontfix`` for the reason given.

**Skipped by the owner** on :issue:`2805`:

* :issue:`3023` -- DSL: a physical layer with no frame format of its own; a DSL
  capture carries PPPoE, which is dissected, or ATM AAL5.
* :issue:`3024` -- ISDN: no single wire format, Q.921 LAPD and then Q.931's
  information elements, and no capture to test against.

**No format to decode**, so each stays generic or
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`:

* :issue:`3025` -- IPX's checksum: no document defines the algorithm, and the
  field reads ``0xFFFF``, not used, in practice.
* :issue:`3026` -- PCAP-NG's vendor block types: IRIG Timestamp and ARINC 429 are
  registered without a format, and Hone's and Sysdig's are defined only in those
  projects' sources.
* :issue:`3041` -- the IPv4 options ZSU, FINN, IMITD, ENCODE, VISA and DPS, and
  the :rfc:`4727` experiments: none has a public option layout.
* :issue:`3042` -- the TCP options Skeeter, Bubba, Trailer Checksum, SNAP and TCP
  Compression Filter: registered to people, with no document.
* :issue:`3043` -- IPv6 routing type 1, Nimrod: IANA cites no document, and
  Nimrod's specification defines no routing-header layout.
* :issue:`3044` -- ICMPv4 types 6 and 32: :rfc:`6918` records no public
  information on type 6, and type 32's only reference is a work in progress no
  archive holds.
* :issue:`3045` -- the SCTP PPIDs whose registration names no document, or only a
  project's sources or a site that does not resolve;
  :func:`~pcapkit.foundation.registry.protocols.transport.register_sctp` serves a
  user who has a definition.
* :issue:`3046` -- the Echo, Discard, Daytime and Character Generator PPIDs: their
  RFCs carry arbitrary octets, so ``Raw`` is already the complete reading.
* :issue:`3543` -- the PPP protocol numbers registered to a vendor or a person, or
  with no reference, for which no published format was found.

**Reassembly behaviour kept as it is**:

* :issue:`3027` -- a default TCP reassembly timeout: no RFC sets one, a default
  would be invented and would split long-lived idle streams, and ``timeout``
  enables one on request.
* :issue:`3028` -- sending the ICMP Time Exceeded an expired IP buffer owes: an
  offline parser has nothing to send it on, so the buffer is released as
  :attr:`~pcapkit.foundation.reassembly.data.Completion.TIMEOUT` and the owed
  message is logged at debug.

**Third-party engine gaps**: those engines are best effort (:issue:`1687`), and
each of these gaps is structural, as the engine does not hand over what
:mod:`pcapkit`'s reassemblers and tracers read:

* :issue:`3029` -- reassembly on PyShark without a registered adapter: tshark
  reports dissected fields rather than octets.
* :issue:`3030` -- ``analyze`` on PyShark: it reads each flow's octets, which
  tshark does not hand over.
* :issue:`3031` -- reassembly and flow tracing on PyPCAP: pypcap does no
  dissection.
* :issue:`3032` -- reassembly and flow tracing on PCAP_CT: pcap-ct exposes
  pypcap's interface, so it has the same gap.
* :issue:`3033` -- IPv6 reassembly on PyPCAPFile: pypcapfile has no IPv6
  decoder.
* :issue:`3213` -- SCTP reassembly on PyPCAPFile: pypcapfile decodes no SCTP,
  which leaves SCTP flow tracing out there too.
* :issue:`3034` -- TCP over IPv6, behind a VLAN tag, in a tunnel or behind an
  extension header, on PyPCAPFile: pypcapfile decodes none of these carriers.
* :issue:`3035` -- tunnelled and extension-header traffic on DPKT: dpkt does not
  decode those chains, and walking them in the adapter was reverted under
  :issue:`1687`.
* :issue:`3036` -- the frames DPKT cannot decode: they are kept raw, so there is
  nothing to reassemble or trace.
* :issue:`3037` -- IPv6 past what Scapy dissects: scapy stops behind AH,
  Mobility, HIP and Shim6, and binds a BSD loopback family per host.
* :issue:`3038` -- DTLS reassembly on DPKT: it reads :mod:`pcapkit`'s own DTLS
  layer, which dpkt never produces.
* :issue:`3039` -- DTLS reassembly on Scapy: likewise, as scapy never produces
  that layer.
* :issue:`3040` -- DTLS reassembly on PyPCAPFile: likewise, as pypcapfile never
  produces that layer.

Remaining Work
--------------

The open work above, each item with its issue. Nothing here is claimed: to take
an item, say so on its issue.

* **The remaining protocols**, each with its issue under
  `More Protocols, More!!!`_.
* **SCTP**, under `SCTP`_: the remaining chunk codes (:issue:`2989`), and every
  DATA and I-DATA chunk of a bundle dispatched (:issue:`2993`). Its payload
  protocols are under `Registered, but Not Dissected`_.
* **The Mobility Header's payload dissectors**, under `Mobility Header`_: the MLD
  and IGMPv3 records of the multicast options (:issue:`2994`) and the :rfc:`6088`
  traffic selectors (:issue:`2990`).
* **Bindings**, under `Registered, but Not Dissected`_: Transparent Ethernet
  Bridging (:issue:`3111`), TCP 8443 (:issue:`3017`) and the other ports over TLS
  (:issue:`3126`), UDP 4500 (:issue:`3124`), and DCCP's ports (:issue:`2999`).
* **SNMPv2c and SNMPv3 read from** |pycrate|_ once it ships their modules
  (:issue:`3697`), under `More Protocols, More!!!`_.
* **IPv6's Traffic Class**, split into DSCP and ECN (:issue:`3000`), under
  `More Protocols, More!!!`_.
* **Per-entry coverage of the option and parameter registries**, below.
* **The test suite shipped in the wheel** (:issue:`3022`), under `Test Cases`_.
* **Iterative dissection**, under `Recursive Dissection, With a Depth Limit`_,
  whose issue is not filed yet.
* **The 2.x protocols**, under `Planned for 2.x`_, whose issues are not filed
  yet, and the IEEE Registration Authority's EtherType list as a second source
  (:issue:`3132`).

**Per-entry coverage of the option and parameter registries.** The option,
parameter, block and frame registries are *enumerated* but not *implemented*
throughout: a code can be registered and named, and still have no per-entry
read/make pair behind it. The goal is to close that gap for every code whose
format is specified, and `Not Planned`_ lists the codes without one. The planned
ones:

* ICMPv6's RPL messages (:issue:`2991`);
* PPP's remaining specified protocol numbers, ICMPv6's remaining Neighbor
  Discovery options, BGP-4's remaining capabilities and path attributes, and
  RSVP's remaining objects and Message Types, which no issue tracks;
* IPv4 options (:issue:`2997`), IPv6 options (:issue:`2996`) and HIP's
  parameters (:issue:`3006`);
* DCCP options (:issue:`2999`) and SCTP's chunk codes (:issue:`2989`);
* DNS RR types and EDNS options (:issue:`3002`), DHCP options (:issue:`3544`), and
  HTTP/2 frame types (:issue:`3003`).

Both halves of the gap are measurable, against the families
:file:`examples/generators/options.py` walks and the ``EXPECTED_FAILURES`` of
:file:`tests/protocols/test_option_roundtrip_unit.py`:

.. code-block:: shell

   # registered codes, and the families they are drawn from
   python -c "import sys; sys.path.insert(0, 'examples/generators'); import options; \
              print(len(options.cases()), len(options.FAMILIES))"

   # codes that do not round-trip, grouped by family
   python -c "import collections, importlib.util, sys; \
              spec = importlib.util.spec_from_file_location('rt', \
                  'tests/protocols/test_option_roundtrip_unit.py'); \
              m = importlib.util.module_from_spec(spec); sys.modules['rt'] = m; \
              spec.loader.exec_module(m); \
              print(collections.Counter(k.split('/')[0] for k in m.EXPECTED_FAILURES))"

Two things to be precise about. The round-trip half is closed:
``EXPECTED_FAILURES`` is empty, so a new entry there records a defect rather than
a deferral. And **round-tripping is not the same as being implemented**: the
harness walks the codes each protocol registers a handler for, not every code
its enumeration names, so what remains is the codes with no per-entry handler,
such as the SCTP chunk types under `SCTP`_ above, which parse as opaque.

This is deliberately **not** the same request as the ``__proto__`` dispatch
registries. Those name whole protocols, so closing a gap there means writing a
dissector, which is the protocol work above. The option and parameter
registries are per-entry formats inside protocols that already exist, so the
work is self-contained. Their harness already fails when a registered code has
no case; what is missing is the implementations behind the codes, not the
accounting of them.
:file:`tests/protocols/test_dispatch_registry_unit.py` gives the ``__proto__``
family the same accounting for whether a registered protocol's dispatch reaches
it.
