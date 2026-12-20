Protocol Family
===============

.. module:: pcapkit.protocols

:mod:`pcapkit.protocols` holds the protocol families.

.. toctree::
   :maxdepth: 1

   protocol
   family
   link/index
   internet/index
   transport/index
   application/index
   misc/index

Every protocol class subclasses :class:`~pcapkit.protocols.protocol.ProtocolBase`,
parsing a packet from its octets or building one from field values:

.. mermaid::

   ---
   config:
     themeCSS: ".cluster-label div { max-width: none !important; }"
     flowchart:
       nodeSpacing: 20
   ---
   flowchart TD
       accTitle: The Protocol Class Hierarchy
       accDescr {
           Flowchart: ProtocolMeta is the metaclass of ProtocolBase, the base of Link,
           Internet, Transport, Application, Protocol, which user customisation derives,
           and the miscellaneous protocols: Header and Frame of the PCAP format, PCAPNG
           of the PCAP-NG format, IP_Pseudo of the checksum pseudo-headers, Raw and
           NoPayload.
       }

       A{{ProtocolMeta}} -.->|metaclass| B(ProtocolBase)
       B --> Link & Internet & Transport & Application
       B --> C(Protocol)
       C --> D([user<br/>customisation ...])

       subgraph misc [Miscellaneous]
           direction TB

           subgraph pcap [PCAP Format]
               direction TB
               Header & Frame
           end

           subgraph pcapng [PCAP-NG Format]
               direction TB
               PCAPNG
           end

           subgraph checksum [Checksum Pseudo-Headers]
               direction TB
               IP_Pseudo
           end

           pcap ~~~ pcapng & checksum
           pcapng & checksum ~~~ Raw & NoPayload
       end
       B --> misc
       Transport ~~~ misc

       click A "protocol.html#pcapkit.protocols.protocol.ProtocolMeta"
       click B "protocol.html#pcapkit.protocols.protocol.ProtocolBase"
       click C "protocol.html#pcapkit.protocols.protocol.Protocol"
       click D "../../ext.html#customising-protocols"
       click Link "link/link.html#pcapkit.protocols.link.link.Link"
       click Internet "internet/internet.html#pcapkit.protocols.internet.internet.Internet"
       click IP_Pseudo "misc/checksum.html#pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo"
       click Transport "transport/transport.html#pcapkit.protocols.transport.transport.Transport"
       click Application "application/application.html#pcapkit.protocols.application.application.Application"
       click Raw "misc/raw.html#pcapkit.protocols.misc.raw.protocol.Raw"
       click NoPayload "misc/no_payload.html#pcapkit.protocols.misc.no_payload.protocol.NoPayload"
       click PCAPNG "misc/pcapng.html#pcapkit.protocols.misc.pcapng.protocol.PCAPNG"
       click Header "misc/pcap.html#pcapkit.protocols.misc.pcap.header.protocol.Header"
       click Frame "misc/pcap.html#pcapkit.protocols.misc.pcap.frame.protocol.Frame"

Each layer's protocols subclass its base, directly or through a family:

.. list-table::
   :header-rows: 1
   :merge-leading:

   * - Layer
     - Family
     - Protocols
   * - :doc:`Link <link/index>`
     - :class:`~pcapkit.protocols.link.link.Link`
     - :class:`~pcapkit.protocols.link.eap.protocol.EAP`,
       :class:`~pcapkit.protocols.link.eapol.protocol.EAPOL`,
       :class:`~pcapkit.protocols.link.ethernet.protocol.Ethernet`,
       :class:`~pcapkit.protocols.link.frad.protocol.FRAD`,
       :class:`~pcapkit.protocols.link.gre.protocol.GRE`,
       :class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11`,
       :class:`~pcapkit.protocols.link.llc.protocol.LLC`,
       :class:`~pcapkit.protocols.link.loopback.protocol.Loopback`,
       :class:`~pcapkit.protocols.link.mpls.protocol.MPLS`,
       :class:`~pcapkit.protocols.link.netlink.protocol.Netlink`,
       :class:`~pcapkit.protocols.link.ppp.protocol.PPP`,
       :class:`~pcapkit.protocols.link.pppoe.protocol.PPPoE`,
       :class:`~pcapkit.protocols.link.radiotap.protocol.Radiotap`,
       :class:`~pcapkit.protocols.link.snap.protocol.SNAP`
   * -
     - :class:`~pcapkit.protocols.link.arp.protocol.ARP`
     - :class:`~pcapkit.protocols.link.inarp.protocol.InARP`
   * -
     - :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`
     - :class:`~pcapkit.protocols.link.l2f.protocol.L2F`,
       :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2`,
       :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`
   * -
     - :class:`~pcapkit.protocols.link.linux_sll.protocol.LinuxSLL`
     - :class:`~pcapkit.protocols.link.linux_sll1.protocol.LinuxSLL1`,
       :class:`~pcapkit.protocols.link.linux_sll2.protocol.LinuxSLL2`
   * -
     - :class:`~pcapkit.protocols.link.vlan.protocol.VLAN`
     - :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag`,
       :class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag`
   * - :doc:`Internet <internet/index>`
     - :class:`~pcapkit.protocols.internet.internet.Internet`
     - :class:`~pcapkit.protocols.internet.ipx.protocol.IPX`
   * -
     - :class:`~pcapkit.protocols.internet.icmp.protocol.ICMP`
     - :class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4`,
       :class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6`
   * -
     - :class:`~pcapkit.protocols.internet.igmp.protocol.IGMP`
     - :class:`~pcapkit.protocols.internet.igmpv1.protocol.IGMPv1`,
       :class:`~pcapkit.protocols.internet.igmpv2.protocol.IGMPv2`,
       :class:`~pcapkit.protocols.internet.igmpv3.protocol.IGMPv3`
   * -
     - :class:`~pcapkit.protocols.internet.ip.protocol.IP`
     - :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4`,
       :class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`
   * -
     - :class:`~pcapkit.protocols.internet.ipsec.protocol.IPsec`
     - :class:`~pcapkit.protocols.internet.ah.protocol.AH`,
       :class:`~pcapkit.protocols.internet.esp.protocol.ESP`; both are IPv6 extension
       headers too
   * -
     - :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext`
     - :class:`~pcapkit.protocols.internet.ipv6_frag.protocol.IPv6_Frag`,
       :class:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts`,
       :class:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route`,
       :class:`~pcapkit.protocols.internet.hopopt.protocol.HOPOPT`,
       :class:`~pcapkit.protocols.internet.mh.protocol.MH`,
       :class:`~pcapkit.protocols.internet.hip.protocol.HIP`,
       :class:`~pcapkit.protocols.internet.shim6.protocol.Shim6`, and
       :class:`~pcapkit.protocols.internet.ah.protocol.AH` and
       :class:`~pcapkit.protocols.internet.esp.protocol.ESP` of the IPsec family
   * - :doc:`Transport <transport/index>`
     - :class:`~pcapkit.protocols.transport.transport.Transport`
     - :class:`~pcapkit.protocols.transport.tcp.protocol.TCP`,
       :class:`~pcapkit.protocols.transport.udp.protocol.UDP`,
       :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`,
       :class:`~pcapkit.protocols.transport.dccp.protocol.DCCP`,
       :class:`~pcapkit.protocols.transport.t2.protocol.T2`
   * - :doc:`Application <application/index>`
     - :class:`~pcapkit.protocols.application.application.Application`
     - :class:`~pcapkit.protocols.application.cdp.protocol.CDP`,
       :class:`~pcapkit.protocols.application.ddp.protocol.DDP`,
       :class:`~pcapkit.protocols.application.dns.protocol.DNS`,
       :class:`~pcapkit.protocols.application.forces.protocol.ForCES`,
       :class:`~pcapkit.protocols.application.imap.protocol.IMAP`,
       :class:`~pcapkit.protocols.application.nntp.protocol.NNTP`,
       :class:`~pcapkit.protocols.application.pop3.protocol.POP3`,
       :class:`~pcapkit.protocols.application.radius.protocol.RADIUS`,
       :class:`~pcapkit.protocols.application.rsvp.protocol.RSVP`,
       :class:`~pcapkit.protocols.application.simco.protocol.SIMCO`,
       :class:`~pcapkit.protocols.application.smtp.protocol.SMTP`,
       :class:`~pcapkit.protocols.application.ssh.protocol.SSH`
   * -
     - :class:`~pcapkit.protocols.application.ap.protocol.AP`
     - :class:`~pcapkit.protocols.application.s1ap.protocol.S1AP`,
       :class:`~pcapkit.protocols.application.rua.protocol.RUA`,
       :class:`~pcapkit.protocols.application.hnbap.protocol.HNBAP`,
       :class:`~pcapkit.protocols.application.nbap.protocol.NBAP`,
       :class:`~pcapkit.protocols.application.x2ap.protocol.X2AP`,
       :class:`~pcapkit.protocols.application.sabp.protocol.SABP`,
       :class:`~pcapkit.protocols.application.rna.protocol.RNA`,
       :class:`~pcapkit.protocols.application.m2ap.protocol.M2AP`,
       :class:`~pcapkit.protocols.application.m3ap.protocol.M3AP`,
       :class:`~pcapkit.protocols.application.xwap.protocol.XwAP`,
       :class:`~pcapkit.protocols.application.ngap.protocol.NGAP`,
       :class:`~pcapkit.protocols.application.xnap.protocol.XnAP`,
       :class:`~pcapkit.protocols.application.f1ap.protocol.F1AP`,
       :class:`~pcapkit.protocols.application.e1ap.protocol.E1AP`,
       :class:`~pcapkit.protocols.application.e2ap.protocol.E2AP`
   * -
     - :class:`~pcapkit.protocols.application.bgp.protocol.BGP`
     - :class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`,
       :class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`,
       :class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3`,
       :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`
   * -
     - :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`
     - :class:`~pcapkit.protocols.application.bootp.protocol.BOOTP`,
       :class:`~pcapkit.protocols.application.dhcpv4.protocol.DHCPv4`,
       :class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6`
   * -
     - FTP Family
     - :class:`~pcapkit.protocols.application.ftp.protocol.FTP`,
       :class:`~pcapkit.protocols.application.ftp_data.protocol.FTP_DATA`, with no
       family base; :class:`~pcapkit.protocols.application.ftp_data.protocol.FTP_DATA`
       subclasses :class:`~pcapkit.protocols.misc.raw.protocol.Raw` too
   * -
     - :class:`~pcapkit.protocols.application.http.protocol.HTTP`
     - :class:`~pcapkit.protocols.application.httpv1.protocol.HTTPv1`,
       :class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2`
   * -
     - :class:`~pcapkit.protocols.application.mqtt.protocol.MQTT`
     - :class:`~pcapkit.protocols.application.mqttv311.protocol.MQTTv311`,
       :class:`~pcapkit.protocols.application.mqttv5.protocol.MQTTv5`
   * -
     - :class:`~pcapkit.protocols.application.ntp.protocol.NTP`
     - :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`,
       :class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`
   * -
     - :class:`~pcapkit.protocols.application.ospf.protocol.OSPF`
     - :class:`~pcapkit.protocols.application.ospfv1.protocol.OSPFv1`,
       :class:`~pcapkit.protocols.application.ospfv2.protocol.OSPFv2`,
       :class:`~pcapkit.protocols.application.ospfv3.protocol.OSPFv3`
   * -
     - :class:`~pcapkit.protocols.application.rarp.protocol.RARP`
     - :class:`~pcapkit.protocols.application.drarp.protocol.DRARP`;
       :class:`~pcapkit.protocols.application.rarp.protocol.RARP` subclasses
       :class:`~pcapkit.protocols.link.arp.protocol.ARP` too
   * -
     - :class:`~pcapkit.protocols.application.rip.protocol.RIP`
     - :class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1`,
       :class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2`,
       :class:`~pcapkit.protocols.application.ripng.protocol.RIPng`
   * -
     - :class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool`
     - :class:`~pcapkit.protocols.application.asap.protocol.ASAP`,
       :class:`~pcapkit.protocols.application.enrp.protocol.ENRP`
   * -
     - :class:`~pcapkit.protocols.application.snmp.protocol.SNMP`
     - :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`,
       :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`,
       :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3`
   * -
     - :class:`~pcapkit.protocols.application.ssl.protocol.SSL`
     - :class:`~pcapkit.protocols.application.tls.protocol.TLS`,
       :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`,
       :class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2`, and
       :class:`~pcapkit.protocols.application.sslv3.protocol.SSLv3`, which subclasses
       :class:`~pcapkit.protocols.application.tls.protocol.TLS`
   * -
     - :class:`~pcapkit.protocols.application.stp.protocol.STP`
     - :class:`~pcapkit.protocols.application.stpv0.protocol.STPv0`,
       :class:`~pcapkit.protocols.application.rstp.protocol.RSTP`,
       :class:`~pcapkit.protocols.application.mstp.protocol.MSTP`
   * -
     - :class:`~pcapkit.protocols.application.tali.protocol.TALI`
     - :class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1`,
       :class:`~pcapkit.protocols.application.taliv2.protocol.TALIv2`

Protocol Registry
-----------------

:attr:`ProtocolBase.__registry__ <pcapkit.protocols.protocol.ProtocolBase.__registry__>`
maps names to protocol classes.
:attr:`ProtocolMeta.registry <pcapkit.protocols.protocol.ProtocolMeta.registry>` reads it
as ``AnyProtocol.registry``, a read-only view importing nothing, and
:meth:`ProtocolBase.get_protocol <pcapkit.protocols.protocol.ProtocolBase.get_protocol>`
returns the class a name maps to.

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.__proto__``, with no alias: read
   :attr:`ProtocolBase.__registry__ <pcapkit.protocols.protocol.ProtocolBase.__registry__>`
   through :meth:`ProtocolBase.get_protocol
   <pcapkit.protocols.protocol.ProtocolBase.get_protocol>` instead (:issue:`2763`).

.. seealso::

   :func:`pcapkit.foundation.registry.protocols.protocol.register_protocol`, which
   registers a protocol.

Header Schema
-------------

.. module:: pcapkit.protocols.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.schema``, with no alias: the module moved here. The
   ``pcapkit.protocols.schema.application``, ``pcapkit.protocols.schema.internet``,
   ``pcapkit.protocols.schema.link``, ``pcapkit.protocols.schema.misc``,
   ``pcapkit.protocols.schema.misc.checksum``, ``pcapkit.protocols.schema.misc.pcap``
   and ``pcapkit.protocols.schema.transport`` subpackages, and the header schemas they
   and ``pcapkit.protocols.schema`` collected, with no alias: each protocol's are in the
   ``schema`` module of its own package, such as
   :mod:`pcapkit.protocols.link.vlan.schema` (:issue:`2534`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.schema.keep_short_read`` and
   ``pcapkit.protocols.schema.schema.replay_short_read``, now
   :func:`pcapkit.corekit.schema.short_read.keep_short_read` and
   :func:`pcapkit.corekit.schema.short_read.replay_short_read` (:issue:`2674`).

.. autoclass:: pcapkit.protocols.schema.Schema
   :no-members:
   :show-inheritance:

   .. autoattribute:: __fields__
      :no-value:

   .. autoattribute:: __payload__
   .. autoattribute:: __additional__
      :no-value:

   .. autoattribute:: __excluded__
      :no-value:

   .. automethod:: from_dict
   .. automethod:: to_dict
   .. automethod:: to_bytes
   .. automethod:: get_payload
   .. automethod:: pack
   .. automethod:: pre_pack
   .. automethod:: unpack
   .. automethod:: pre_unpack
   .. automethod:: post_process
   .. automethod:: __init_subclass__
   .. automethod:: __new__
   .. automethod:: _cut_short_read

.. autoclass:: pcapkit.protocols.schema.EnumSchema
   :no-members:
   :show-inheritance:

   .. autoattribute:: __default__
      :no-value:
   .. autoattribute:: __enum__
      :no-value:

   .. autoproperty:: registry

   .. automethod:: register

   .. automethod:: __init_subclass__

.. autodecorator:: pcapkit.protocols.schema.schema_final

Internal Definitions
~~~~~~~~~~~~~~~~~~~~

.. autoclass:: pcapkit.protocols.schema.SchemaMeta
   :no-members:
   :show-inheritance:

   .. automethod:: __prepare__

.. autoclass:: pcapkit.protocols.schema.EnumMeta
   :no-members:
   :show-inheritance:

   .. autoproperty:: registry

.. autoclass:: pcapkit.protocols.schema._EnumRegistry
   :no-members:
   :show-inheritance:

   .. automethod:: __missing__

Type Variables
~~~~~~~~~~~~~~

.. data:: _VT
   :type: typing.Any

.. data:: _ET
   :type: enum.Enum

.. data:: _ST
   :type: typing.Type[pcapkit.protocols.schema.Schema]

Data Model
----------

.. module:: pcapkit.protocols.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.data`` and ``pcapkit.protocols.data.protocol``, with no
   alias: the modules merged here. The ``pcapkit.protocols.data.application``,
   ``pcapkit.protocols.data.internet``, ``pcapkit.protocols.data.link``,
   ``pcapkit.protocols.data.misc``, ``pcapkit.protocols.data.misc.checksum``,
   ``pcapkit.protocols.data.misc.pcap`` and ``pcapkit.protocols.data.transport``
   subpackages, and the data models they and ``pcapkit.protocols.data`` collected, with
   no alias: each protocol's are in the ``data`` module of its own package, such as
   :mod:`pcapkit.protocols.link.vlan.data` (:issue:`2534`).

.. autoclass:: pcapkit.protocols.data.Data
   :members:
   :show-inheritance:

   .. autoattribute:: __included__
      :no-value:

   .. autoattribute:: __excluded__
      :no-value:

      .. seealso::

         :func:`Protocol._decode_next_layer <pcapkit.protocols.protocol.Protocol._decode_next_layer>`,
         which inserts ``__next_name__`` and ``__next_type__``.
