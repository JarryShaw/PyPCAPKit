.. _protocol-family-grouping:

Protocol Family Grouping
------------------------

A protocol family is a base class named after the family plus its member classes.
The selectors on :class:`~pcapkit.protocols.protocol.Protocol` match against what each
class returns from :meth:`~pcapkit.protocols.protocol.Protocol.id`. Each ruling names
the thread it was set on.

The ``id()`` Criterion
~~~~~~~~~~~~~~~~~~~~~~

**A family base lists its direct concrete subclasses**, leaving out an abstract
intermediate and everything beneath it. Ruled in review of :pr:`2441`; no issue holds
the ruling. The list takes either form:

* **Members only.** :meth:`IP.id() <pcapkit.protocols.internet.ip.protocol.IP.id>` is
  ``('IPv4', 'IPv6')``; :class:`~pcapkit.protocols.internet.ah.protocol.AH` and
  :class:`~pcapkit.protocols.internet.esp.protocol.ESP` are not in it, since they belong to
  the separate abstract :class:`~pcapkit.protocols.internet.ipsec.protocol.IPsec`, whose
  :meth:`~pcapkit.protocols.internet.ipsec.protocol.IPsec.id` is ``('AH', 'ESP')``.
  :meth:`HTTP.id() <pcapkit.protocols.application.http.protocol.HTTP.id>` is
  ``('HTTP/1', 'HTTP/2')``, and
  :meth:`OSPF.id() <pcapkit.protocols.application.ospf.protocol.OSPF.id>` is
  ``('OSPFv1', 'OSPFv2', 'OSPFv3')``.
* **The base's own name, then the members.**
  :meth:`VLAN.id() <pcapkit.protocols.link.vlan.protocol.VLAN.id>` is
  ``('VLAN', 'C_Tag', 'S_Tag')`` and
  :meth:`L2TP.id() <pcapkit.protocols.link.l2tp.protocol.L2TP.id>` is
  ``('L2TP', 'L2F', 'L2TPv2', 'L2TPv3')``.

:meth:`ARP.id() <pcapkit.protocols.link.arp.protocol.ARP.id>` is ``('ARP',)`` alone; see
:ref:`protocol-family-shapes`.

Abstract Family Names
~~~~~~~~~~~~~~~~~~~~~

**An abstract family name composes its members.** Ruled on :issue:`2462`:
:class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext` lists its direct concrete
members in its ``id()``, and each member narrows its own ``id()`` to itself.

Grouping by Name
~~~~~~~~~~~~~~~~

**Members share a base because they share a name, not a wire format.** HTTP/1 and
HTTP/2 share :class:`~pcapkit.protocols.application.http.protocol.HTTP`, IPv4 and IPv6 share
:class:`~pcapkit.protocols.internet.ip.protocol.IP`, AH and ESP share
:class:`~pcapkit.protocols.internet.ipsec.protocol.IPsec`, and SSLv2 and SSLv3 share
:class:`~pcapkit.protocols.application.ssl.protocol.SSL` (:ref:`below <protocol-family-ssl>`).
Ruled in review of :pr:`2441`; no issue holds the ruling.

**So a protocol class named** ``<X>v<N>``, ``<X>ng`` **or** ``<X><N>`` **subclasses**
``<X>`` **where a protocol class** ``<X>`` **exists**, as
:class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` subclasses
:class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`, ruled on :issue:`3601`.
:file:`tests/project/test_protocol_family_names_3624_unit.py` fails on one that does
not (:issue:`3624`). :class:`~pcapkit.protocols.application.pop3.protocol.POP3` passes,
as no ``POP`` class exists.

**The 3GPP application protocols and O-RAN's E2AP share**
:class:`~pcapkit.protocols.application.ap.protocol.AP`, as the application protocols
(*AP*) of their radio network layer, RUA, RNA and SABP among them (:issue:`3012`). Each
member narrows ``id()`` to itself and is bound to its own payload protocol identifiers,
so the base dispatches nothing.

**A carrier is not in its payload's family**:
:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` (:ieee:`802.1X-2020` clause 11) carries
:class:`~pcapkit.protocols.link.eap.protocol.EAP` (:rfc:`3748`) as a layer, not as an alternative
at one position. Ruled in review of :pr:`3674` (:issue:`2974`).

.. _protocol-family-ssl:

The SSL Family
~~~~~~~~~~~~~~

**SSLv2 and SSLv3 share a base by name, though only SSLv3 shares TLS's record
layer.** The owner asked on :pr:`2441` for this grouping to be recorded here; no issue
holds the ruling. By the ``id()`` criterion,
:meth:`SSL.id() <pcapkit.protocols.application.ssl.protocol.SSL.id>` is
``('SSLv2', 'TLS', 'DTLS')``, without SSLv3, which subclasses TLS.

**One** :class:`~pcapkit.protocols.application.tls.protocol.TLS` **class reads SSLv3 through
TLS 1.3**, in the ARP shape (:ref:`protocol-family-shapes`): ``id()`` stays
``('TLS',)`` and ``alias`` names the version read. Only record version ``0x0300`` is
branded SSLv3, in ``name`` as well as ``alias``; every later version is TLS.
:class:`~pcapkit.protocols.application.sslv3.protocol.SSLv3` ``('SSLv3',)`` narrows ``id()``
and the alias it reads before a record is read, as
:class:`~pcapkit.protocols.link.inarp.protocol.InARP` does under ARP, and nothing dispatches to
it: an SSLv3 record on TCP port 443 parses as TLS with alias ``SSLv3``.
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` ``('DTLS',)`` reads DTLS 1.0, 1.2 and
1.3 the same way.

TCP port 443 binds TLS, and UDP port 5684 and SCTP's over-DTLS payload protocol
identifiers (:rfc:`6083`) bind DTLS.
:class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2` ``('SSLv2',)`` is bound to no port:
on 443, TLS offers SSLv2 a segment whose first record it rejects, and a record SSLv2
takes stays a TLS layer with alias ``SSLv2``. So ``'SSL' in`` selects both TLS and
DTLS layers, and ``'SSLv3' in`` and ``'SSLv2' in`` select the TLS layers port 443 parsed
by their alias (:ref:`below <protocol-family-selectors>`).

**A TLS extension decodes only where its RFC defines it**, ruled in review of
:pr:`2874` (:issue:`2853`): in the handshake messages that RFC, or the IANA registry's
TLS 1.3 column, names, and in a DTLS record alone for a type the IANA registry marks
DTLS-only, as ``connection_id`` (:rfc:`9146#section-10.2`). Anywhere else its octets
are kept, and ``make`` refuses to build it from keyword arguments. The shared decoders
learn the record layer from
:attr:`SSL._dtls <pcapkit.protocols.application.ssl.protocol.SSL._dtls>`, which
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` sets, rather than by
testing for their member. :envvar:`PCAPKIT_MIMIC` at ``wireshark`` gates each
extension by message as Wireshark does instead, which lifts the DTLS-only gate, as
Wireshark reads ``connection_id`` in TLS too (:ref:`SSL's Mimic Mode
<mimic-mode-ssl>`).
:ref:`rfc-conformance` holds the rules the gate and the switch follow.

.. _protocol-family-dispatch:

Dispatching Bases
~~~~~~~~~~~~~~~~~

**A registry binds a family's base only where its code cannot tell the members apart,
and there the base picks the member.** IP protocol number 2 is IGMP's in every version,
as 89 is OSPF's, and the TCP and UDP ports bound to HTTP are the family's, so
:class:`~pcapkit.protocols.internet.igmp.protocol.IGMP`'s ``_dispatch``,
:meth:`~pcapkit.protocols.application.http.protocol.HTTP._dispatch_version` and
:meth:`OSPF._dispatch <pcapkit.protocols.application.ospf.protocol.OSPF._dispatch>` read the
octets to choose. Every registry that reaches IPv4, IPv6, AH, ESP, TLS or DTLS has a code for
that member alone, so no registry binds :class:`~pcapkit.protocols.internet.ip.protocol.IP`,
:class:`~pcapkit.protocols.internet.ipsec.protocol.IPsec` or
:class:`~pcapkit.protocols.application.ssl.protocol.SSL`, and none of the three defines
``read()``. Ruled for IGMP on :pr:`2444` and for SSL on :pr:`2441`; no issue holds
either ruling. The asymmetry is deliberate and concerns the registry only; parsing or
building through a base directly is the rule below.

**A versioned family's base dispatches on both paths** (:issue:`2524`). Parsing
octets through it, building it from fields and its ``from_data`` give a
member, never an instance of the base, and a subclass of the base is constructed as
itself.

**The member is the one the** ``version`` **keyword names, or else the one the octets
or the data model carry, and never one a field picks.** ``version`` names the member
on either path, unchecked against the octets it is given; where their format carries
a version, the member's own parser refuses another's. Without it, octets give the
member the version they carry, where the format has one, and ``from_data`` reads the
data model's class or its ``version``, as the table below gives. No field picks a
member, not even a field only one member takes, and no member is a default: fields
without ``version`` raise :exc:`~pcapkit.utilities.exceptions.ProtocolError`, and a
field the member does not take fails that member's own keyword check. Ruled on
:issue:`2574`. A class parsed or built directly takes ``version`` too, which must be
its own: a member's, or, for a subclass outside the members, the one an IGMP class
states in its ``version`` (a subclass of the other bases has none). The keyword reaches
no hook: an IP layer hands its own version to the layer it carries through the private
next-layer channel, so the check never meets it (:issue:`2840`).

**A versioned family's base derives** :class:`~pcapkit.protocols.family.VersionedBase`
**and declares its members, rather than writing the dispatch out** (:issue:`3945`).
BGP, DHCP, HTTP, ICMP, IGMP, IP, L2TP, LinuxSLL, MQTT, NTP, OSPF, RIP, SNMP and STP do:
each lists its members in :attr:`~pcapkit.protocols.family.VersionedBase.__members__`
and any ``version`` it takes in
:attr:`~pcapkit.protocols.family.VersionedBase.__versions__`. BGP, IP, L2TP, MQTT, OSPF,
RIP and SNMP override :meth:`~pcapkit.protocols.family.VersionedBase._version_of` to
read the version, and DHCP, HTTP, IGMP, NTP and STP override
:meth:`~pcapkit.protocols.family.VersionedBase._member_of_octets` to pick the member by
other means. IGMP overrides
:meth:`~pcapkit.protocols.family.VersionedBase._check_version` as well, to check
``version`` against the one its class states. The base keeps the rules above for them
and words their refusals alike, as ``IP: an empty packet names no member`` and
``SNMP: an empty packet names no member``.

**A base that peeks at the octets to pick its member wraps its** ``__new__`` **in**
:func:`~pcapkit.protocols.protocol._read_ahead`, which reads a stream that cannot seek
once, as far as ``length``, for the member to parse those octets (:issue:`4072`), and
hands :obj:`bytes` on as a stream holding them, so the base peeks them as it would
that stream, a negative ``length`` included (:issue:`4076`).

The member a call with octets or fields through a family's dispatching base gives, as
a decision:

.. mermaid::

   flowchart TD
       accTitle: The Member for Octets or Fields
       accDescr {
           Flowchart: octets or fields passed through a family's dispatching base
           construct a subclass of the base as itself. Otherwise version=, or for TALI a
           TALIContext, names the version, unchecked against the octets. Without one,
           fields raise ProtocolError, but for TALI's fields of a defined OPCODE, whose
           OPCODE and LENGTH give the member. Octets raise ProtocolError where the
           format carries no version, as for ICMP and LinuxSLL, give the version they
           carry where it does, as for HTTP, IGMP, IP, L2TP, MQTT, OSPF, RIP, SNMP and
           STP, and give the member a discriminator names where the format carries one
           instead: DHCP's option 53, NTP's Mode, and TALI's OPCODE and LENGTH. BGP
           octets give the version a BGP-1 header carries unless their BGPContext
           names a later one, else an OPEN's, else their BGPContext's, else 4. A
           version gives its member, or raises ProtocolError where it has none, as for
           L2TP's 4.
       }

       IN["octets or fields<br/>through a family's dispatching base"] --> SUB
       SUB{"called on a subclass<br/>of the base?"}
       SUB -->|yes| SELF["constructed as itself"]
       SUB -->|no| VER{"version= given?<br/>TALI: a TALIContext?"}
       VER -->|"no: fields<br/>(other than TALI's<br/>of a defined OPCODE)"| ERR["ProtocolError"]
       VER -->|"no: octets"| OCT{"does the format<br/>carry a version?"}
       VER -->|"yes: unchecked<br/>against the octets"| HAS
       VER -->|"no: TALI's fields,<br/>their OPCODE<br/>and LENGTH"| MEM
       OCT -->|"no: ICMP, LinuxSLL"| ERR
       OCT -->|"yes: HTTP, IGMP,<br/>IP, L2TP, MQTT,<br/>OSPF, RIP, SNMP, STP"| HAS
       OCT -->|"no, but a discriminator:<br/>DHCP's option 53,<br/>NTP's Mode, TALI's<br/>OPCODE and LENGTH"| MEM
       OCT -->|"in a BGP-1 header unless<br/>a later BGPContext, or an OPEN:<br/>BGP, else its BGPContext's, else 4"| HAS
       HAS{"a member for<br/>that version?"}
       HAS -->|"no, e.g. L2TP's 4"| ERR
       HAS -->|yes| MEM["that member"]

And the member ``from_data`` gives through that base:

.. mermaid::

   flowchart TD
       accTitle: The Member for from_data
       accDescr {
           Flowchart: from_data through a family's dispatching base constructs a
           subclass of the base as itself. Otherwise IGMP, IP, L2TP, MQTT, OSPF and SNMP
           read the data's version, and TALI its TALIContext's version, which gives its
           member, or raises ProtocolError where it has none, as for L2TP's 4. TALI
           without a TALIContext gives the member the data's OPCODE and LENGTH name.
           BGP, DHCP, HTTP, ICMP, LinuxSLL, NTP, RIP and STP give the member whose data
           model the data is, and raise ProtocolError on other data, such as a dict.
       }

       IN["from_data<br/>through a family's dispatching base"] --> SUB
       SUB{"called on a subclass<br/>of the base?"}
       SUB -->|yes| SELF["constructed as itself"]
       SUB -->|no| FD{"which base?"}
       FD -->|"IGMP, IP, L2TP, MQTT,<br/>OSPF, SNMP:<br/>the data's version;<br/>TALI: the<br/>TALIContext's version"| HAS
       FD -->|"TALI, without one:<br/>the data's OPCODE<br/>and LENGTH"| MEM
       FD -->|"BGP, DHCP, HTTP,<br/>ICMP, LinuxSLL,<br/>NTP, RIP, STP"| DM{"a member's<br/>data model?"}
       HAS{"a member for<br/>that version?"}
       HAS -->|"no, e.g. L2TP's 4"| ERR["ProtocolError"]
       HAS -->|yes| MEM["that member"]
       DM -->|yes| MEM
       DM -->|"no, e.g. a dict"| ERR2["ProtocolError"]

.. list-table::
   :header-rows: 1
   :widths: 13 15 42 30

   * - Base
     - ``version``
     - Octets without ``version``
     - ``from_data``
   * - :class:`~pcapkit.protocols.application.bgp.protocol.BGP`
     - ``1``, ``2``, ``3``, ``4``
     - :meth:`~pcapkit.protocols.application.bgp.protocol.BGP._version_of`: a BGP-1
       header's Version unless the
       :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` names a later
       one, else an OPEN's, else the context's, else 4
     - the data model; a :obj:`dict` is refused
   * - :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`
     - none, below
     - :meth:`~pcapkit.protocols.application.dhcp.protocol.DHCP._classify`: the DHCP
       Message Type option, whole before any option runs past its field, gives BOOTP or
       DHCPv4, never DHCPv6
     - the data model; a :obj:`dict` is refused
   * - :class:`~pcapkit.protocols.application.http.protocol.HTTP`
     - ``1``, ``2``
     - :meth:`~pcapkit.protocols.application.http.protocol.HTTP._dispatch_version`: the
       connection preface, a start line or a frame header
     - the data model; a :obj:`dict` is refused
   * - :class:`~pcapkit.protocols.internet.igmp.protocol.IGMP`
     - ``1``, ``2``, ``3``
     - :meth:`~pcapkit.protocols.internet.igmp.protocol.IGMP._dispatch`: type, max response
       time and length, placed by
       :meth:`~pcapkit.protocols.internet.igmp.protocol.IGMP._classify`
     - ``version``, which each IGMP data model carries though no octet does,
       ruled on :issue:`2574`
   * - :class:`~pcapkit.protocols.internet.ip.protocol.IP`
     - ``4``, ``6``
     - the Version nibble
     - ``version``
   * - :class:`~pcapkit.protocols.internet.icmp.protocol.ICMP`
     - ``4``, ``6``
     - refused, below
     - the data model; a :obj:`dict` is refused
   * - :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`
     - ``1``, ``2``, ``3``
     - the version nibble, ``9`` read as ``1``, as L2F's ``Ver`` is its low three bits
     - ``version``
   * - :class:`~pcapkit.protocols.link.linux_sll.protocol.LinuxSLL`
     - ``1``, ``2``
     - refused, below
     - the data model; a :obj:`dict` is refused
   * - :class:`~pcapkit.protocols.application.mqtt.protocol.MQTT`
     - ``4``, ``5``
     - :meth:`MQTT._version_of <pcapkit.protocols.application.mqtt.protocol.MQTT._version_of>`:
       the Protocol Version of a CONNECT packet, or the packet type and Remaining Length
       where one member alone lays them out; else the
       :class:`~pcapkit.protocols.application.mqtt.protocol.MQTTContext` given, below
     - ``version``
   * - :class:`~pcapkit.protocols.application.ntp.protocol.NTP`
     - none, below
     - :meth:`~pcapkit.protocols.application.ntp.protocol.NTP._member_of_mode`: the
       Mode, the low three bits of the first octet; Mode 7 is refused
     - the data model; a :obj:`dict` is refused
   * - :class:`~pcapkit.protocols.application.ospf.protocol.OSPF`
     - ``1``, ``2``, ``3``
     - the Version octet
     - ``version``
   * - :class:`~pcapkit.protocols.application.rip.protocol.RIP`
     - ``1``, ``2``, and one over ``2``, RIPv1's
     - the Version octet, one over ``2`` RIPv1's to read, as
       :rfc:`1058#section-3.4` has it
     - the data model; a :obj:`dict` is refused
   * - :class:`~pcapkit.protocols.application.snmp.protocol.SNMP`
     - ``0``, ``1``, ``3``
     - :meth:`SNMP._version_of <pcapkit.protocols.application.snmp.protocol.SNMP._version_of>`:
       the ``version`` ``INTEGER`` opening the message
     - ``version``
   * - :class:`~pcapkit.protocols.application.stp.protocol.STP`
     - ``0``, ``2``, ``3``
     - :meth:`~pcapkit.protocols.application.stp.protocol.STP._classify`: the
       BPDU Type, the Protocol Version Identifier and the length, as
       :ieee:`802.1Q-2022` clause 14.4 validates a BPDU
     - the data model; a :obj:`dict` is refused
   * - :class:`~pcapkit.protocols.application.tali.protocol.TALI`
     - none; a :class:`~pcapkit.protocols.application.tali.protocol.TALIContext`,
       below
     - :meth:`~pcapkit.protocols.application.tali.protocol.TALI._member_of`: the
       first member whose LENGTH values take the OPCODE and LENGTH, else the first
       whose OPCODEs hold the OPCODE, else ``TALIv1``, whose parse refuses the
       octets; version 1.0 first (:rfc:`3094#section-4.3`)
     - the ``TALIContext``, else the data's OPCODE and LENGTH, as for octets; a
       :obj:`dict` is probed too, and data of no defined OPCODE is refused

HTTP octets carry their version, but the HTTP data models have no top-level
``version`` field, only HTTP/1's ``receipt.version`` string, so
:meth:`HTTP.from_data <pcapkit.protocols.application.http.protocol.HTTP.from_data>` reads the
data model's class. It refuses a :obj:`dict` even though the ``receipt`` and ``sid``
keys would tell the members apart, since no key picks a member (:issue:`2628`).
:meth:`STP.from_data <pcapkit.protocols.application.stp.protocol.STP.from_data>` reads
the data model's class too, an application of that ruling (:issue:`3115`): a BPDU's
version does not pick its member, as a Configuration BPDU is one whatever its version
and a BPDU of version 3 or more that fails the MST checks is an RST BPDU.
:meth:`RIP.from_data <pcapkit.protocols.application.rip.protocol.RIP.from_data>` reads
the data model's class as well (:issue:`2982`), as RIPng's version 1 is RIPv1's:
:class:`~pcapkit.protocols.application.ripng.protocol.RIPng` joins the family by
`Grouping by Name`_, as DHCPv6 does below, and UDP port 521, its own, binds it, so no
octets through the base give it.

**MQTT octets carry their version in a CONNECT packet alone** (:issue:`2977`). A
packet whose type and Remaining Length one member alone lays out, such as AUTH, a
CONNACK of more than two octets or a DISCONNECT of more than zero octets, gives that
member, and any other, such as PUBLISH, is refused through the base unless the parse
is given an :class:`~pcapkit.protocols.application.mqtt.protocol.MQTTContext` naming
the version the connection's CONNECT negotiated. The base keeps no state between
packets, so a capture mixing connections is never read by another connection's
version.

**BGP octets carry their version in an OPEN alone from BGP-2 on** (:issue:`2981`),
as MQTT octets do in a CONNECT, at the octet each version keeps there
(:rfc:`1163#section-7`), and BGP-1's in each header (:rfc:`1105#section-3.1`). So a
header of a two-octet Marker of all ones, a Length of 8 to 1024, a Version of 1 and a
Type of 1 to 5 gives :class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`,
unless a :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` names a later
version, whose Marker need be all ones only in an OPEN or with no authentication
(:rfc:`1163#section-4.1`); an OPEN gives the member of its Version, which refuses an
OPEN of another; and any other message the member the context's ``version`` names,
else :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`, so that a BGP-4
capture holding no OPEN is still read (:issue:`3749`). Its data models from BGP-2
on have no ``version`` field, only an OPEN's ``message.version``, so
:meth:`BGP.from_data <pcapkit.protocols.application.bgp.protocol.BGP.from_data>` reads
the data model's class, as HTTP's does.

**Octets that carry no version are refused through the base without** ``version``
(:issue:`2574`). An ICMP message and a Linux cooked-capture header have no version
field: the enclosing layer names it, by IP protocol number 1 or 58 and by link type
113 or 276, and those registries bind the members. So ``ICMP(...)`` and
``LinuxSLL(...)`` on octets raise :exc:`~pcapkit.utilities.exceptions.ProtocolError`
rather than guess, as does their ``from_data`` on a :obj:`dict`, whose keys pick no
member. A version a family has no member for, such as L2TP's ``4`` or SNMP's ``2``
(SNMPv2u), raises the same way.

**A base may also join two protocols where the RFC defines one as the extension of
the other on the same wire format and port**, the one exception to `Grouping by
Name`_, ruled in review of :pr:`3199` (:issue:`2959`). :rfc:`2131#section-1` builds DHCP
on BOOTP, whose message format and UDP ports 67 and 68 it keeps, so
:class:`~pcapkit.protocols.application.dhcp.protocol.DHCP` dispatches between
:class:`~pcapkit.protocols.application.bootp.protocol.BOOTP` and
:class:`~pcapkit.protocols.application.dhcpv4.protocol.DHCPv4`, which share no name.
Such a family has no version, and takes no ``version``. Unlike ICMP's and LinuxSLL's
above, its octets are not refused, since they carry their own discriminator: a DHCP
message is one whose options carry the DHCP Message Type option whole before any
option runs past its field (:rfc:`2131#section-3`), which :meth:`DHCP._classify
<pcapkit.protocols.application.dhcp.protocol.DHCP._classify>` reads. Its
``from_data`` reads the data model's class, fields through the base raise
:exc:`~pcapkit.utilities.exceptions.ProtocolError`, since nothing names a member, and
each member builds itself and refuses the other's octets, fields and data model.
:class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` joins the family by
`Grouping by Name`_ instead, with UDP ports 546 and 547 its own: no octets through the
base give it, since nothing in a message tells it from the other two, and
``from_data`` gives it from its data model (:issue:`3624`).

**NTP's base takes the same shape**, though its messages carry a Version Number, since
its members split on the Mode rather than the version (:issue:`2968`):
:class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage` reads NTPv2,
NTPv3 and NTPv4, whose header is the same (`Member Shapes`_), and
:class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl` the control
messages of Mode 6 (:rfc:`9327#section-2`). So it takes no ``version``, which stays the
members' Version Number field. Its octets give the member their Mode names, which
:meth:`NTP._member_of_mode <pcapkit.protocols.application.ntp.protocol.NTP._member_of_mode>`
reads, refusing Mode 7, reserved for private use; its ``from_data`` reads the data
model's class; and fields through the base raise
:exc:`~pcapkit.utilities.exceptions.ProtocolError`, as no field picks a member, not even
the ``mode`` both members take.

**TALI's base takes a** ``TALIContext`` **in place of** ``version``, ruled in review
of :pr:`3678` (:issue:`3010`). A TALI message carries no version, though
:class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1` and
:class:`~pcapkit.protocols.application.taliv2.protocol.TALIv2` take other LENGTH values
for some OPCODEs (:rfc:`3094#section-4.5`), so a
:class:`~pcapkit.protocols.application.tali.protocol.TALIContext` names the member on
every path. Without one, the base probes the OPCODE and LENGTH, of the octets on a
parse and of the fields or the data on a construction, rather than refusing as
:issue:`2574` requires of a family whose octets carry no version.
:meth:`TALI._member_of <pcapkit.protocols.application.tali.protocol.TALI._member_of>`
gives the first member whose LENGTH values take them; else the first whose OPCODEs
hold the OPCODE, as only version 2.0 has ``mgmt``, ``xsrv`` and ``spcl``, the member
then warning of or refusing the LENGTH; else ``TALIv1``, whose parse refuses
octets of no OPCODE :rfc:`3094` defines. Each step tries version 1.0 first,
as each end assumes it until a ``moni`` announces 2.0 (:rfc:`3094#section-4.3`).
Fields and data of no such OPCODE are refused, as no member has a format for them. A
member refuses a ``TALIContext`` naming another version, as an OSPF member refuses
another's ``version``.

**Octets neither version takes**, a frameless HTTP/2 connection preface among them,
are :class:`~pcapkit.protocols.misc.raw.protocol.Raw` with no ``error`` on the transport path,
and a direct ``HTTP(...)`` on them raises
:exc:`~pcapkit.utilities.exceptions.ProtocolError` (:issue:`2524`). Octets the
dispatcher gives :class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` that its parser
then refuses, such as a preface and three octets, are
:class:`~pcapkit.protocols.misc.raw.protocol.Raw` with the parser's ``error``.

.. _protocol-family-refusals:

Handled Refusals
~~~~~~~~~~~~~~~~

**A refusal a next-layer fallback handles is quiet**, for every protocol, not only a
family's members (:issue:`2588`). The fallback,
:func:`~pcapkit.corekit.decorators.beholder`, decorates
:meth:`Protocol._import_next_layer <pcapkit.protocols.protocol.Protocol._import_next_layer>`
and the overrides that parse a next layer themselves.
An override that only chooses where to parse, as
:meth:`Application._import_next_layer
<pcapkit.protocols.application.application.Application._import_next_layer>`,
:meth:`TLS._import_next_layer <pcapkit.protocols.application.tls.protocol.TLS._import_next_layer>`
and BGP's are, is not decorated: it delegates to a decorated method, the base's or its
own ``_import_next_*``. The decorated call runs inside a
:class:`~pcapkit.utilities.exceptions.CaughtByCaller` block naming
:exc:`~pcapkit.utilities.exceptions.ProtocolError`. A refused layer, the HTTP/2 case
above or a GRE header of a nonzero version, is then recorded on the ``error`` of the
:class:`~pcapkit.protocols.misc.raw.protocol.Raw` that replaces it, and nowhere else: nothing
reaches the ``pcapkit`` logger at any level, and neither :func:`sys.excepthook` nor
:func:`threading.excepthook` is replaced. A refusal the parser handles is the control
flow :class:`~pcapkit.utilities.exceptions.BaseError`'s quiet mode exists for, and
installing a hook from an error the library caught itself is a process-wide side
effect.

A parse whose refusal a fallback absorbs without
:func:`~pcapkit.corekit.decorators.beholder` follows the same rule through an explicit
``CaughtByCaller(ProtocolError)`` around it, as
:meth:`DTLS.analyze_handshake <pcapkit.protocols.application.dtls.protocol.DTLS.analyze_handshake>`
keeps a body that does not decode raw -- an application of :issue:`2588`'s rule rather
than a ruling of its own. :meth:`Protocol.analyze <pcapkit.protocols.protocol.Protocol.analyze>`
and :meth:`Transport.analyze <pcapkit.protocols.transport.transport.Transport.analyze>`
keep a payload that does not parse as a ``Raw`` the same way, log any other error at
:data:`logging.WARNING` as :func:`~pcapkit.corekit.decorators.beholder` does, and drop
the failed parse's warnings as a replaced next layer's are dropped (:issue:`2862`). An
empty payload they keep as ``NoPayload`` unparsed, as a frame keeps an empty next layer,
where a parse on its own would read a header cut before its first octet (:issue:`2880`).

**The block spans the whole call to the next layer**, not the refusal alone. Every
:exc:`~pcapkit.utilities.exceptions.ProtocolError` built while that call is on the
stack is quiet, at any depth, unless an inner
:class:`~pcapkit.utilities.exceptions.CaughtByCaller` says otherwise:

* one a parser below catches itself, such as the ``supported_versions`` peek of
  :meth:`SSL._tls_negotiates <pcapkit.protocols.application.ssl.protocol.SSL._tls_negotiates>`
  or TLS's SSLv2 trial, which is then recorded nowhere;
* one reporting library state rather than the octets, such as a
  :class:`~pcapkit.corekit.module.ModuleDescriptor` entry whose class its module has
  since lost -- by a later removal, or by a write to ``__proto__`` directly, since
  :func:`~pcapkit.foundation.registry.protocols.transport.register_tcp` refuses such an entry --
  which ends as the ``Raw`` layer's ``error``;
* one raised by an inner fallback's recovery, since the block of the fallback around
  it is still active.

What stays loud:

* **Building the refusing layer directly.** ``GRE(...)`` or ``IPv4(...)`` on the same
  octets raises an error that logs at :data:`logging.CRITICAL` and, outside development
  mode, installs the hooks.
* **Any other error class.** An error the fallback absorbs is as loud as it was
  constructed, and :func:`~pcapkit.corekit.decorators.beholder` logs it at
  :data:`logging.WARNING` as well. Inside a payload
  :meth:`Protocol._make_payload <pcapkit.protocols.protocol.Protocol._make_payload>`
  rebuilds, it is quiet, as the owner ruled on :issue:`2711`: the layer the payload
  is rebuilt for parses the same octets again and reports it there, once.
* **A refusal built under an inner** ``CaughtByCaller()``. A block naming no class,
  such as the one :meth:`~pcapkit.corekit.enum.EnumRegistry.register` enters, makes
  errors loud again inside the fallback's.
* **The outermost fallback's recovery.** Reading the payload and building the ``Raw``
  run after the block has ended, so under the outermost
  :func:`~pcapkit.corekit.decorators.beholder` of a parse an error raised there reaches
  the caller loud. Each block restores the one around it on exit, so none outlives
  that parse.

.. _protocol-family-shapes:

Member Shapes
~~~~~~~~~~~~~

**Versions that differ significantly are separate members under a shared base**, as
OSPFv1, OSPFv2 and OSPFv3 are; a version that only changes a field and adds features
may stay one class with a dynamic alias, but explicit members are preferred, for
parsing and for construction alike. Ruled in review of :pr:`3107` (:issue:`3105`).

.. list-table::
   :header-rows: 1
   :widths: 22 38 40

   * - Shape
     - ``id()``
     - In the tree
   * - Narrow to self
     - the member's own name only
     - :class:`~pcapkit.protocols.internet.ah.protocol.AH` ``('AH',)``,
       :class:`~pcapkit.protocols.internet.esp.protocol.ESP` ``('ESP',)``;
       :class:`IGMPv2 <pcapkit.protocols.internet.igmpv2.protocol.IGMPv2>` ``('IGMPv2',)`` and
       :class:`IGMPv3 <pcapkit.protocols.internet.igmpv3.protocol.IGMPv3>` ``('IGMPv3',)`` --
       :class:`IGMPv1 <pcapkit.protocols.internet.igmpv1.protocol.IGMPv1>` narrows the same way,
       but to the RFC canonical name rather than a versioned one
       (:ref:`protocol-family-canonical-names`);
       :class:`HTTPv1 <pcapkit.protocols.application.httpv1.protocol.HTTPv1>` ``('HTTP/1',)``
       and :class:`HTTPv2 <pcapkit.protocols.application.httpv2.protocol.HTTPv2>`
       ``('HTTP/2',)``; :class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2`
       ``('SSLv2',)``; :class:`OSPFv1 <pcapkit.protocols.application.ospfv1.protocol.OSPFv1>`
       ``('OSPFv1',)``, :class:`OSPFv2 <pcapkit.protocols.application.ospfv2.protocol.OSPFv2>`
       ``('OSPFv2',)`` and :class:`OSPFv3 <pcapkit.protocols.application.ospfv3.protocol.OSPFv3>`
       ``('OSPFv3',)``; :class:`~pcapkit.protocols.application.rstp.protocol.RSTP`
       ``('RSTP',)`` and :class:`~pcapkit.protocols.application.mstp.protocol.MSTP`
       ``('MSTP',)`` -- :class:`~pcapkit.protocols.application.stpv0.protocol.STPv0`
       narrows to ``('STP',)``, as IGMPv1 does (:ref:`protocol-family-canonical-names`),
       and :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` to
       ``('SNMP',)``, while :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`
       and :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3` keep
       ``('SNMPv2c',)`` and ``('SNMPv3',)``;
       :class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2` ``('RIPv2',)`` and
       :class:`~pcapkit.protocols.application.ripng.protocol.RIPng` ``('RIPng',)`` --
       :class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1` narrows to
       ``('RIP',)``, as SNMPv1 does;
       :class:`~pcapkit.protocols.application.bootp.protocol.BOOTP` ``('BOOTP',)`` and
       :class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` ``('DHCPv6',)`` --
       :class:`~pcapkit.protocols.application.dhcpv4.protocol.DHCPv4` narrows to
       ``('DHCP',)``, as ICMPv4 does;
       :class:`MQTTv311 <pcapkit.protocols.application.mqttv311.protocol.MQTTv311>`
       ``('MQTTv311',)`` and :class:`MQTTv5 <pcapkit.protocols.application.mqttv5.protocol.MQTTv5>`
       ``('MQTTv5',)``;
       :class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3` ``('BGP-3',)`` and
       :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` ``('BGP-4',)`` --
       :class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1` and
       :class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2` narrow to
       ``('BGP',)``, as RIPv1 does;
       :class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`
       ``('NTPControl',)`` --
       :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage` narrows to
       ``('NTP',)``, as DHCPv4 does;
       :class:`~pcapkit.protocols.application.ngap.protocol.NGAP` ``('NGAP',)`` and every
       other member of :class:`~pcapkit.protocols.application.ap.protocol.AP`;
       :class:`~pcapkit.protocols.link.l2f.protocol.L2F` ``('L2F', 'L2TPv1')`` adds the alias
       its version nibble gives it, as it is no version of L2TP (:rfc:`2661#section-3.1`)
   * - Family-inclusive
     - the member's label plus the family name
     - :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag` ``('C_Tag', 'VLAN')``,
       :class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag` ``('S_Tag', 'VLAN')``;
       :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` ``('L2TP', 'L2TPv2')``,
       :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3` ``('L2TP', 'L2TPv3')``
   * - One parser, dynamic alias
     - fixed, whichever protocol was read
     - :class:`~pcapkit.protocols.link.arp.protocol.ARP` ``('ARP',)`` reads the operation
       code and reports ARP, RARP, DRARP or InARP through
       :attr:`~pcapkit.protocols.protocol.Protocol.alias`;
       :class:`~pcapkit.protocols.application.tls.protocol.TLS` ``('TLS',)`` reports SSLv3 or a
       TLS version, and :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`
       ``('DTLS',)`` a DTLS version (:ref:`protocol-family-ssl`);
       :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`
       ``('NTP',)`` reports NTPv2, NTPv3 or NTPv4

Nothing dispatches to :class:`~pcapkit.protocols.link.inarp.protocol.InARP` ``('InARP',)``:
under EtherType ``0x0806``, operation 8 parses as ARP with alias ``InARP``.
Only :class:`~pcapkit.protocols.application.rarp.protocol.RARP` ``('RARP', 'DRARP')`` is bound
to EtherType ``0x8035``
(:attr:`~pcapkit.const.reg.ethertype.EtherType.Reverse_Address_Resolution_Protocol`).
A parsed RARP takes ``DRARP`` as its alias for operation 5, and
:class:`~pcapkit.protocols.application.drarp.protocol.DRARP` ``('DRARP',)`` inherits the
``index_member()`` of RARP.

A family-inclusive member is selected by any sibling's registry key (a key of
:attr:`ProtocolBase.__registry__ <pcapkit.protocols.protocol.ProtocolBase.__registry__>`),
because each expands to the shared family name
(:ref:`below <protocol-family-selectors>`). A narrow member is selected by its own name
and by the key of each family whose ``id()`` lists it: ``HTTPv1`` and ``HTTPv2`` by
``HTTP``, and ``AH`` and ``ESP`` by ``IPsec`` and by ``IPv6_Ext`` where IPv4 carries
them. Under IPv6 they are no layer of their own but entries of
:attr:`IPv6.extension_headers <pcapkit.protocols.internet.ipv6.protocol.IPv6.extension_headers>`,
so on an ``Ethernet:IPv6:AH`` frame ``'AH' in``, ``'IPsec' in`` and ``'IPv6_Ext' in``
are all ``False``; only ``frame.protochain`` matches them.

Chained Records
~~~~~~~~~~~~~~~

**TLS and SSLv2 records sharing a TCP segment, and DTLS records sharing a UDP datagram,
are chained layers, not a list on one layer** (:issue:`2517`, :issue:`2567`,
:issue:`2535`): each record dissected after the first is the previous record's payload,
so a TLS or DTLS record's dynamic alias names its own version -- a ``ServerHello`` then a
``ChangeCipherSpec`` read ``TCP:TLS 1.3:TLS 1.2``, and a DTLS 1.2 record then a DTLS 1.3
unified-header record read ``UDP:DTLS 1.2:DTLS 1.3`` -- and an SSLv2 ``CLIENT-HELLO``
then a ``CLIENT-MASTER-KEY`` read ``TCP:SSLv2:SSLv2``.

**HTTP/2 frames chain the same way** (:issue:`2536`): a ``SETTINGS`` frame then a
``WINDOW_UPDATE`` read ``TCP:HTTP/2:HTTP/2``. A later whole frame that fails to decode
is :class:`~pcapkit.protocols.misc.raw.protocol.Raw` with the rest of the segment and the
parser's ``error``, a frame the segment ends inside stays
:class:`~pcapkit.protocols.misc.raw.protocol.Raw` with none, and ``protocol=``, ``layer=`` and
:data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT` stop the chain, as for TLS.

.. _protocol-family-canonical-names:

Canonical Names
~~~~~~~~~~~~~~~

**A versioned protocol's display name includes its version** -- a preference stated
in review of :pr:`2444`, not a settled rule; no issue holds it.
:class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2`'s ``name`` is
``Layer 2 Tunnelling Protocol version 2``. The HTTP/1.1 and HTTP/2 classes define no
``name`` of their own, so they report ``Hypertext Transfer Protocol``, which carries
no version.

**A member's alias is the name its documents give it, version included**
(:issue:`3719`): :class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4`,
:class:`~pcapkit.protocols.internet.igmpv1.protocol.IGMPv1`,
:class:`~pcapkit.protocols.application.dhcpv4.protocol.DHCPv4`,
:class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`,
:class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1` and
:class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2` read ``ICMPv4``
(:rfc:`4884#section-1`), ``IGMPv1`` (:rfc:`2236#section-2.1`), ``DHCPv4``
(:rfc:`8415#section-4.2`), ``SNMPv1`` (:rfc:`3411#section-2.14`), ``RIPv1``
(:rfc:`1923`) and ``BGP-2`` (:rfc:`1267`, Appendix 3), though each
``id()`` below drops the version. STPv0 reads ``STP``, which no document names apart
from the family, BGPv1 ``BGP-1``, the family's name for the Version 1 its header
carries, and NTPMessage ``NTP`` before a message names its version; their bases
always build a member, so no layer reads a base's alias.

**ICMPv4 is the case where the RFC's own name carries no version.** Ruled in review
of :pr:`2446` (:issue:`2436`): ``ICMPv4`` keeps its versioned class and module name,
but its ``id()`` drops the version for the RFC canonical name (:rfc:`792` names it
plain ``ICMP``), and its ``name`` carries no "version 4". ``ICMPv6`` keeps its own
version, since :rfc:`4443` names it with one.

**DHCPv4 takes ICMPv4's shape**, an application of it (:issue:`2959`). :rfc:`2131`
names its protocol plain ``DHCP`` and :rfc:`3396` calls it DHCPv4, so the member is
:class:`~pcapkit.protocols.application.dhcpv4.protocol.DHCPv4`, whose ``id()`` is
``('DHCP',)``, and the base holds the family name:
:meth:`DHCP.id() <pcapkit.protocols.application.dhcp.protocol.DHCP.id>` is
``('DHCP', 'BOOTP', 'DHCPv6')``. So ``'DHCP' in`` selects every member's layers, and
``'BOOTP' in`` and ``'DHCPv6' in`` only their own.

**NTP takes DHCPv4's shape**, an application of it (:issue:`2968`). :rfc:`5905` names
its protocol plain ``NTP``, so
:meth:`NTPMessage.id() <pcapkit.protocols.application.ntp_message.protocol.NTPMessage.id>`
is ``('NTP',)`` and its ``alias`` names the version read, as ``NTPv4``, while
:meth:`NTPControl.id() <pcapkit.protocols.application.ntp_control.protocol.NTPControl.id>`
is ``('NTPControl',)``, and
:meth:`NTP.id() <pcapkit.protocols.application.ntp.protocol.NTP.id>` is
``('NTP', 'NTPControl')``. So ``'NTP' in`` selects both members' layers and
``'NTPControl' in`` only the control message's.

**IGMPv1 follows the same shape**, ruled in review of :pr:`2506`; no issue holds the
ruling.
:rfc:`1112` names IGMPv1's protocol plain ``IGMP``, so
:meth:`IGMPv1.id() <pcapkit.protocols.internet.igmpv1.protocol.IGMPv1.id>` is ``('IGMP',)``,
while
:meth:`IGMPv2.id() <pcapkit.protocols.internet.igmpv2.protocol.IGMPv2.id>` and
:meth:`IGMPv3.id() <pcapkit.protocols.internet.igmpv3.protocol.IGMPv3.id>` keep their own
versions, ``('IGMPv2',)`` and ``('IGMPv3',)``, since :rfc:`2236` and :rfc:`3376` name
them with one. The family base's ``id()`` follows:
:meth:`IGMP.id() <pcapkit.protocols.internet.igmp.protocol.IGMP.id>` is
``('IGMP', 'IGMPv2', 'IGMPv3')``, the family-inclusive shape, because IGMPv1's
canonical name and the family's own name are the same string -- the same shape
:meth:`ICMP.id() <pcapkit.protocols.internet.icmp.protocol.ICMP.id>` takes, ``('ICMP', 'ICMPv6')``.

**STP takes IGMP's shape**, an application of it rather than a ruling of its own
(:issue:`3115`). :ieee:`802.1D-2004` names the version 0 protocol plain ``STP``, so
:meth:`STPv0.id() <pcapkit.protocols.application.stpv0.protocol.STPv0.id>` is
``('STP',)``, while RSTP and MSTP keep their own names, and
:meth:`STP.id() <pcapkit.protocols.application.stp.protocol.STP.id>` is
``('STP', 'RSTP', 'MSTP')``. The member takes the package name ``STPv0``, after the
Protocol Version Identifier it sends, since the family base holds ``STP``.

**SNMP takes STP's shape** (:issue:`2979`). :rfc:`1157` names its protocol plain
``SNMP``, so :meth:`SNMPv1.id() <pcapkit.protocols.application.snmpv1.protocol.SNMPv1.id>`
is ``('SNMP',)``, while SNMPv2c and SNMPv3 keep the names :rfc:`3584#section-1.2` and
:rfc:`3584#section-1.3` give them, and
:meth:`SNMP.id() <pcapkit.protocols.application.snmp.protocol.SNMP.id>` is
``('SNMP', 'SNMPv2c', 'SNMPv3')``. The member takes the package name ``SNMPv1``, as
:rfc:`3584#section-1.1` names it, since the family base holds ``SNMP``.

**RIP takes SNMP's shape** (:issue:`2982`). :rfc:`1058` names its protocol plain
``RIP``, so :meth:`RIPv1.id() <pcapkit.protocols.application.ripv1.protocol.RIPv1.id>`
is ``('RIP',)``, while RIPv2 and RIPng keep the names :rfc:`2453` and :rfc:`2080` give
them, and :meth:`RIP.id() <pcapkit.protocols.application.rip.protocol.RIP.id>` is
``('RIP', 'RIPv2', 'RIPng')``. The member takes the package name ``RIPv1``, as
:rfc:`1923` names it, since the family base holds ``RIP``.

**HTTP takes the RFC names as well** (:issue:`2524`). :rfc:`9113` names its protocol
``HTTP/2``, so :meth:`HTTPv2.id() <pcapkit.protocols.application.httpv2.protocol.HTTPv2.id>` is
``('HTTP/2',)``. :rfc:`9112` names ``HTTP/1.1``, but the HTTP/1 class also reads
messages declaring 1.0 or 0.9, so
:meth:`HTTPv1.id() <pcapkit.protocols.application.httpv1.protocol.HTTPv1.id>` is the major
version, ``('HTTP/1',)``, and ``alias`` carries the exact one. No member's name
is the family's, so :meth:`HTTP.id() <pcapkit.protocols.application.http.protocol.HTTP.id>`
lists the members alone, ``('HTTP/1', 'HTTP/2')``, the shape of
:meth:`IP.id() <pcapkit.protocols.internet.ip.protocol.IP.id>`.

**BGP takes RIP's shape** (:issue:`3749`). :rfc:`1105` and :rfc:`1163` name their
protocol plain ``BGP``, so
:meth:`BGPv1.id() <pcapkit.protocols.application.bgpv1.protocol.BGPv1.id>` and
:meth:`BGPv2.id() <pcapkit.protocols.application.bgpv2.protocol.BGPv2.id>` are
``('BGP',)``, while BGP-3 and BGP-4 keep the names :rfc:`1267` and :rfc:`4271`
give them (:issue:`2981`), which their ``alias`` reads, and
:meth:`BGP.id() <pcapkit.protocols.application.bgp.protocol.BGP.id>` is
``('BGP', 'BGP-3', 'BGP-4')``. The members take the package names ``BGPv1``,
``BGPv2``, ``BGPv3`` and ``BGPv4``, after the Version their header or OPEN carries,
since the family base holds ``BGP``.

.. _protocol-family-selectors:

Selector Matching
~~~~~~~~~~~~~~~~~

**A family name selects every version, and each version name selects its own.**
Ruled in review of :pr:`2443` (:issue:`2438`). On an IPv4 frame, ``'IP' in`` is
``True`` and ``'IPv6' in`` is ``False``. On an IPv6 frame, ``'IP' in`` is ``True``
and ``'IPv4' in`` is ``False``.

HTTP follows it too (:issue:`2524`). On an HTTP/1.1 frame, ``'HTTP' in`` and
``'HTTP/1' in`` are ``True`` and ``'HTTP/2' in`` is ``False``, since the layer is
:class:`~pcapkit.protocols.application.httpv1.protocol.HTTPv1`; an HTTP/2 frame is the reverse.

What a selector on a frame or a layer reaches is defined by
:meth:`~pcapkit.protocols.protocol.Protocol.expand_comp`,
:meth:`~pcapkit.protocols.protocol.Protocol.__contains__`,
:meth:`~pcapkit.protocols.protocol.Protocol.__getitem__` and ``Protocol.__eq__``.
Selectors are case-insensitive: ``'ipv4' in`` an IPv4 frame is ``True``.

* **String** ``==`` compares against the class and its own ``id()`` only; the selector
  is not expanded. On a parsed IPv4 layer, ``ipv4 == 'IPv4'`` is ``True`` and
  ``ipv4 == 'IP'`` is ``False``. On a parsed C-Tag layer, ``== 'VLAN'`` is ``True``,
  since ``VLAN`` is in its ``id()``, and ``== 'S_Tag'`` is ``False``, though
  ``'S_Tag' in`` the layer is ``True``. On a parsed HTTP/1.1 layer, ``== 'HTTP/1'`` is
  ``True`` and ``== 'HTTP'`` is ``False``, since no member's ``id()`` carries
  ``HTTP``, though ``'HTTP' in`` the layer is ``True``.
* ``in`` **and** ``[]`` expand the selector first. A registry key becomes its class
  plus that class's ``id()``, as does a class object, and a layer matches when any of
  those appears among its own class, ``id()`` and alias (:issue:`3719`). So
  ``'S_Tag' in`` a C-Tag frame is ``True``: ``S_Tag`` expands to ``S_Tag`` and
  ``VLAN``, and the C-Tag layer's ``id()`` carries ``VLAN``.
* A string that is **not** a registry key is matched by name alone against each
  layer's ``id()`` and alias, so ``'HTTP/1.1' in frame`` is ``True`` on an HTTP/1.1
  frame, by alias.

:class:`~pcapkit.corekit.protochain.ProtoChain`'s
:meth:`~pcapkit.corekit.protochain.ProtoChain.index`,
:meth:`~pcapkit.corekit.protochain.ProtoChain.count` and ``in`` match the same way,
against the alias each entry recorded, so ``'HTTP/1.1' in frame.protochain`` is ``True``
too.

No Invented Suffixes
~~~~~~~~~~~~~~~~~~~~

**The family base takes the family's own name.**
:class:`~pcapkit.protocols.internet.ip.protocol.IP`,
:class:`~pcapkit.protocols.internet.ipsec.protocol.IPsec`,
:class:`~pcapkit.protocols.application.http.protocol.HTTP`,
:class:`~pcapkit.protocols.link.vlan.protocol.VLAN` and
:class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` are the precedent. No ``_Family`` suffix is
added, as ruled in review of :pr:`2446` (:issue:`2436`).

**A protocol has a package of its own, named after it, whose modules take their
role** (:issue:`2534`): ``protocol`` holds the dissector, ``schema`` its header
schema and ``data`` its data model, and each holds the class named after the
package; ``const`` holds its constants, where it has any (:ref:`utilities-or-corekit`).
The package's ``__init__`` exports the protocol class alone, and binds
each class its ``schema`` and ``data`` modules define as ``Schema_<name>`` and
``Data_<name>`` outside ``__all__``, as 1.5.1's aggregators exposed them, ruled in
review of :pr:`2753` (:issue:`2534`). The class
takes the package's name whatever its canonical name and ``id()``: the family base
takes the family's name and a member its versioned name, so
:mod:`~pcapkit.protocols.internet.igmpv1` holds
:class:`~pcapkit.protocols.internet.igmpv1.protocol.IGMPv1`, though its ``id()`` is
``('IGMP',)`` (:ref:`above <protocol-family-canonical-names>`). **A package holds
one protocol class.** The framework is exempt: :mod:`~pcapkit.protocols.protocol`
holds the bases :class:`~pcapkit.protocols.protocol.ProtocolBase` and
:class:`~pcapkit.protocols.protocol.Protocol`, :mod:`~pcapkit.protocols.schema` and
:mod:`~pcapkit.protocols.data` hold the schema and data-model bases, and a layer's
base stays in ``<layer>/<layer>.py``. The naming was ruled on :issue:`2529`, the
package layout on :issue:`2534`.

A package's ``__init__`` imports its protocol class, then the ``Schema_*`` aliases
under a heading, then the ``Data_*`` aliases under theirs, as
:mod:`~pcapkit.protocols.internet.ipv4` does:

.. code-block:: python

   from pcapkit.protocols.internet.ipv4.protocol import IPv4

   # Header Schemas
   from pcapkit.protocols.internet.ipv4.schema import EOOLOption as Schema_EOOLOption
   ...

   # Data Models
   from pcapkit.protocols.internet.ipv4.data import EOOLOption as Data_EOOLOption
   ...

   __all__ = ['IPv4']

A package whose ``schema`` or ``data`` module defines no class has no block for it.
Each block keeps :program:`isort`'s own order and wrapping, and :program:`isort`
leaves the file alone: the ``[tool.isort]`` section of :file:`pyproject.toml` skips
these files with ``filter_files`` set, so one named on the command line is skipped
too, and ``make isort`` skips every ``__init__.py`` besides. Ruled in review of
:pr:`2753` (:issue:`2534`).

**The packages above a protocol's package import it on first use**, ruled by the
owner in session and recorded on :issue:`2730`. :mod:`pcapkit.protocols`, its
layer packages, :mod:`~pcapkit.protocols.misc.pcap` and
:mod:`~pcapkit.protocols.misc.checksum` name each protocol class under
``if TYPE_CHECKING:`` and bind the ``__getattr__`` and ``__dir__`` that
:func:`~pcapkit.utilities.importlib.lazy_exports` returns, as a :mod:`pcapkit.const`
package does (:ref:`const-vendor-pairing`), and :mod:`pcapkit` re-exports
:mod:`pcapkit.protocols` the same way. A protocol's own package keeps the imports
above, since importing its ``protocol`` module imports its ``schema`` and ``data``
anyway. The by-name registry,
:attr:`ProtocolBase.__registry__ <pcapkit.protocols.protocol.ProtocolBase.__registry__>`,
names each built-in protocol by a :class:`~pcapkit.corekit.module.ModuleDescriptor`
rather than by its class, so it imports none of them (:issue:`2763`).

**A family's shared pieces live in the family base's package**, and its members
import them (:issue:`2534`): :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag`
and :class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag` read the schema and data
model of :mod:`~pcapkit.protocols.link.vlan`, the option helpers HOPOPT and
IPv6-Opts share are in :mod:`pcapkit.protocols.internet.ipv6_ext.schema`, and the
TLS record data models the SSL family's dissectors read are in
:mod:`pcapkit.protocols.application.ssl.data`. A base never reads a member's
schema or data module, since the member imports the base.

The name match ignores case and underscores: :mod:`~pcapkit.protocols.link.c_tag`
holds :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag` and
:mod:`~pcapkit.protocols.link.linux_sll1` holds
:class:`~pcapkit.protocols.link.linux_sll1.protocol.LinuxSLL1`. **The** ``schema``
**and** ``data`` **modules follow the same rule**: the top-level class takes the
package's name, and sub-structure classes such as
:class:`~pcapkit.protocols.internet.igmpv3.schema.Query` share its module. Ruled on
:issue:`2529`.
