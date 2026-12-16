Protocol Family
===============

.. module:: pcapkit.protocols

:mod:`pcapkit.protocols` holds the protocol families.

.. toctree::
   :maxdepth: 1

   protocol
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

Each layer's protocols subclass its base, starting with
:class:`~pcapkit.protocols.link.link.Link`:

.. mermaid::

   ---
   config:
     flowchart:
       nodeSpacing: 25
   ---
   flowchart TD
       Link --> link

       subgraph link [Link Layer]
           direction TB

           subgraph arp [ARP Family]
               direction TB
               ARP --> InARP
           end

           subgraph l2tp [L2TP Family]
               direction TB
               L2TP --> L2F & L2TPv2 & L2TPv3
           end

           subgraph sll [LinuxSLL Family]
               direction TB
               LinuxSLL --> LinuxSLL1["LINUX_SLL"] & LinuxSLL2["LINUX_SLL2"]
           end

           subgraph vlan [VLAN Family]
               direction TB
               VLAN --> C_Tag["C-Tag"] & S_Tag["S-Tag"]
           end

           EAP ~~~ GRE ~~~ Netlink ~~~ SNAP ~~~ l2tp ~~~ sll
           EAPOL ~~~ IEEE802_11["802.11"] ~~~ PPP ~~~ arp ~~~ l2tp
           Ethernet ~~~ LLC ~~~ PPPoE ~~~ vlan ~~~ l2tp
           FRAD ~~~ Loopback ~~~ Radiotap ~~~ vlan
       end

       click Link "link/link.html#pcapkit.protocols.link.link.Link"
       click EAP "link/eap.html#pcapkit.protocols.link.eap.protocol.EAP"
       click EAPOL "link/eapol.html#pcapkit.protocols.link.eapol.protocol.EAPOL"
       click Ethernet "link/ethernet.html#pcapkit.protocols.link.ethernet.protocol.Ethernet"
       click FRAD "link/frad.html#pcapkit.protocols.link.frad.protocol.FRAD"
       click GRE "link/gre.html#pcapkit.protocols.link.gre.protocol.GRE"
       click IEEE802_11 "link/ieee802_11.html#pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11"
       click L2TP "link/l2tp.html#pcapkit.protocols.link.l2tp.protocol.L2TP"
       click L2F "link/l2f.html#pcapkit.protocols.link.l2f.protocol.L2F"
       click L2TPv2 "link/l2tpv2.html#pcapkit.protocols.link.l2tpv2.protocol.L2TPv2"
       click L2TPv3 "link/l2tpv3.html#pcapkit.protocols.link.l2tpv3.protocol.L2TPv3"
       click LinuxSLL "link/linux_sll.html#pcapkit.protocols.link.linux_sll.protocol.LinuxSLL"
       click LinuxSLL1 "link/linux_sll1.html#pcapkit.protocols.link.linux_sll1.protocol.LinuxSLL1"
       click LinuxSLL2 "link/linux_sll2.html#pcapkit.protocols.link.linux_sll2.protocol.LinuxSLL2"
       click LLC "link/llc.html#pcapkit.protocols.link.llc.protocol.LLC"
       click Loopback "link/loopback.html#pcapkit.protocols.link.loopback.protocol.Loopback"
       click Netlink "link/netlink.html#pcapkit.protocols.link.netlink.protocol.Netlink"
       click PPP "link/ppp.html#pcapkit.protocols.link.ppp.protocol.PPP"
       click PPPoE "link/pppoe.html#pcapkit.protocols.link.pppoe.protocol.PPPoE"
       click Radiotap "link/radiotap.html#pcapkit.protocols.link.radiotap.protocol.Radiotap"
       click SNAP "link/snap.html#pcapkit.protocols.link.snap.protocol.SNAP"
       click VLAN "link/vlan.html#pcapkit.protocols.link.vlan.protocol.VLAN"
       click C_Tag "link/c_tag.html#pcapkit.protocols.link.c_tag.protocol.C_Tag"
       click S_Tag "link/s_tag.html#pcapkit.protocols.link.s_tag.protocol.S_Tag"
       click ARP "link/arp.html#pcapkit.protocols.link.arp.protocol.ARP"
       click InARP "link/inarp.html#pcapkit.protocols.link.inarp.protocol.InARP"

Then :class:`~pcapkit.protocols.internet.internet.Internet`:

.. mermaid::

   ---
   config:
     flowchart:
       nodeSpacing: 20
   ---
   flowchart TD
       Internet --> internet

       subgraph internet [Internet Layer]
           direction TB

           subgraph ip [IP Family]
               direction TB
               IP --> IPv4 & IPv6
           end

           subgraph icmp [ICMP Family]
               direction TB
               ICMP --> ICMPv4 & ICMPv6
           end

           subgraph igmp [IGMP Family]
               direction TB
               IGMP --> IGMPv1 & IGMPv2 & IGMPv3
           end

           subgraph ipsec [IPsec Family]
               IPsec --> AH & ESP
           end

           subgraph ipv6ext [IPv6 Extension Header]
               IPv6_Ext["IPv6-Ext"] --> IPv6-Frag & IPv6-Opts & IPv6-Route
               IPv6_Ext --> HOPOPT & MH & HIP
           end

           IPv6_Ext --> AH & ESP

           ip & icmp ~~~ IPX & igmp ~~~ IPv6_Ext
           IPv6-Frag ~~~ HOPOPT
           IPv6-Opts ~~~ MH
           IPv6-Route ~~~ HIP
           MH ~~~ IPsec
       end

       click Internet "internet/internet.html#pcapkit.protocols.internet.internet.Internet"
       click AH "internet/ah.html#pcapkit.protocols.internet.ah.protocol.AH"
       click ESP "internet/esp.html#pcapkit.protocols.internet.esp.protocol.ESP"
       click HIP "internet/hip.html#pcapkit.protocols.internet.hip.protocol.HIP"
       click IGMP "internet/igmp.html#pcapkit.protocols.internet.igmp.protocol.IGMP"
       click IGMPv1 "internet/igmpv1.html#pcapkit.protocols.internet.igmpv1.protocol.IGMPv1"
       click IGMPv2 "internet/igmpv2.html#pcapkit.protocols.internet.igmpv2.protocol.IGMPv2"
       click IGMPv3 "internet/igmpv3.html#pcapkit.protocols.internet.igmpv3.protocol.IGMPv3"
       click HOPOPT "internet/hopopt.html#pcapkit.protocols.internet.hopopt.protocol.HOPOPT"
       click ICMP "internet/icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP"
       click ICMPv4 "internet/icmpv4.html#pcapkit.protocols.internet.icmpv4.protocol.ICMPv4"
       click ICMPv6 "internet/icmpv6.html#pcapkit.protocols.internet.icmpv6.protocol.ICMPv6"
       click IP "internet/ip.html#pcapkit.protocols.internet.ip.protocol.IP"
       click IPsec "internet/ipsec.html#pcapkit.protocols.internet.ipsec.protocol.IPsec"
       click IPv4 "internet/ipv4.html#pcapkit.protocols.internet.ipv4.protocol.IPv4"
       click IPv6 "internet/ipv6.html#pcapkit.protocols.internet.ipv6.protocol.IPv6"
       click IPv6_Ext "internet/ipv6_ext.html#pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext"
       click IPv6-Frag "internet/ipv6_frag.html#pcapkit.protocols.internet.ipv6_frag.protocol.IPv6_Frag"
       click IPv6-Opts "internet/ipv6_opts.html#pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts"
       click IPv6-Route "internet/ipv6_route.html#pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route"
       click IPX "internet/ipx.html#pcapkit.protocols.internet.ipx.protocol.IPX"
       click MH "internet/mh.html#pcapkit.protocols.internet.mh.protocol.MH"

Then :class:`~pcapkit.protocols.transport.transport.Transport`:

.. mermaid::

   flowchart TD
       Transport --> transport

       subgraph transport [Transport Layer]
           direction TB

           TCP & UDP & SCTP & DCCP
       end

       click Transport "transport/transport.html#pcapkit.protocols.transport.transport.Transport"
       click TCP "transport/tcp.html#pcapkit.protocols.transport.tcp.protocol.TCP"
       click UDP "transport/udp.html#pcapkit.protocols.transport.udp.protocol.UDP"
       click SCTP "transport/sctp.html#pcapkit.protocols.transport.sctp.protocol.SCTP"
       click DCCP "transport/dccp.html#pcapkit.protocols.transport.dccp.protocol.DCCP"

And :class:`~pcapkit.protocols.application.application.Application`:

.. mermaid::

   ---
   config:
     flowchart:
       nodeSpacing: 20
       rankSpacing: 30
   ---
   flowchart TD
       %% ARP and Raw, of other layers, are drawn here as the second
       %% bases of RARP and FTP_DATA.

       Application --> application

       subgraph application [Application Layer]
           direction TB

           subgraph ap [AP Family]
               direction TB
               S1AP ~~~ SABP ~~~ NGAP
               RUA ~~~ RNA ~~~ XnAP
               HNBAP ~~~ M2AP ~~~ F1AP
               NBAP ~~~ M3AP ~~~ E1AP
               X2AP ~~~ XwAP ~~~ E2AP
           end

           subgraph dhcp [DHCP Family]
               direction TB
               DHCP --> BOOTP & DHCPv4 & DHCPv6
           end

           subgraph http [HTTP Family]
               direction TB
               HTTP --> h1["HTTP/1.x"] & h2["HTTP/2"]
           end

           subgraph mqtt [MQTT Family]
               direction TB
               MQTT --> MQTTv311["MQTT v3.1.1"] & MQTTv5["MQTT v5.0"]
           end

           subgraph ntp [NTP Family]
               direction TB
               NTP --> NTPMessage & NTPControl["NTP Control Message"]
           end

           subgraph ospf [OSPF Family]
               direction TB
               OSPF --> OSPFv1 & OSPFv2 & OSPFv3
           end

           subgraph rserpool [RSerPool Family]
               direction TB
               RSerPool --> ASAP & ENRP
           end

           subgraph snmp [SNMP Family]
               direction TB
               SNMP --> SNMPv1 & SNMPv2c & SNMPv3
           end

           subgraph ssl [SSL Family]
               direction TB
               SSL --> TLS & DTLS & SSLv2
               TLS --> SSLv3
           end

           subgraph stp [STP Family]
               direction TB
               STP --> STPv0 & RSTP & MSTP
           end

           subgraph tali [TALI Family]
               direction TB
               TALI --> TALIv1 & TALIv2
           end

           subgraph rarp [RARP Family]
               RARP --> DRARP
           end

           %% Mermaid's getData and findNonClusterChild end the edge into this box at the
           %% first node of the subgraph defined last in it, so FTP Family, on the top row, is last.
           subgraph ftp [FTP Family]
               FTP & FTP_DATA["FTP-DATA"]
           end

           DRARP ~~~ RADIUS
           DDP ~~~ ForCES ~~~ SIMCO
           DNS ~~~ IMAP ~~~ SMTP
           FTP ~~~ NNTP ~~~ SSH
           FTP_DATA ~~~ POP3 ~~~ AP
           AP --> ap
           RADIUS & SIMCO & SMTP & SSH ~~~ ap
           ap ~~~ dhcp ~~~ http ~~~ mqtt ~~~ ntp ~~~ ospf ~~~ rserpool ~~~ snmp ~~~ ssl ~~~ stp ~~~ tali
       end

       ARP --> RARP
       Raw --> FTP_DATA

       click ARP "link/arp.html#pcapkit.protocols.link.arp.protocol.ARP"
       click Application "application/application.html#pcapkit.protocols.application.application.Application"
       click AP "application/ap.html#pcapkit.protocols.application.ap.protocol.AP"
       click S1AP "application/s1ap.html#pcapkit.protocols.application.s1ap.protocol.S1AP"
       click RUA "application/rua.html#pcapkit.protocols.application.rua.protocol.RUA"
       click HNBAP "application/hnbap.html#pcapkit.protocols.application.hnbap.protocol.HNBAP"
       click NBAP "application/nbap.html#pcapkit.protocols.application.nbap.protocol.NBAP"
       click X2AP "application/x2ap.html#pcapkit.protocols.application.x2ap.protocol.X2AP"
       click SABP "application/sabp.html#pcapkit.protocols.application.sabp.protocol.SABP"
       click RNA "application/rna.html#pcapkit.protocols.application.rna.protocol.RNA"
       click M2AP "application/m2ap.html#pcapkit.protocols.application.m2ap.protocol.M2AP"
       click M3AP "application/m3ap.html#pcapkit.protocols.application.m3ap.protocol.M3AP"
       click XwAP "application/xwap.html#pcapkit.protocols.application.xwap.protocol.XwAP"
       click NGAP "application/ngap.html#pcapkit.protocols.application.ngap.protocol.NGAP"
       click XnAP "application/xnap.html#pcapkit.protocols.application.xnap.protocol.XnAP"
       click F1AP "application/f1ap.html#pcapkit.protocols.application.f1ap.protocol.F1AP"
       click E1AP "application/e1ap.html#pcapkit.protocols.application.e1ap.protocol.E1AP"
       click E2AP "application/e2ap.html#pcapkit.protocols.application.e2ap.protocol.E2AP"
       click DDP "application/ddp.html#pcapkit.protocols.application.ddp.protocol.DDP"
       click DHCP "application/dhcp.html#pcapkit.protocols.application.dhcp.protocol.DHCP"
       click BOOTP "application/bootp.html#pcapkit.protocols.application.bootp.protocol.BOOTP"
       click DHCPv4 "application/dhcpv4.html#pcapkit.protocols.application.dhcpv4.protocol.DHCPv4"
       click DHCPv6 "application/dhcpv6.html#pcapkit.protocols.application.dhcpv6.protocol.DHCPv6"
       click DNS "application/dns.html#pcapkit.protocols.application.dns.protocol.DNS"
       click ForCES "application/forces.html#pcapkit.protocols.application.forces.protocol.ForCES"
       click HTTP "application/http.html#pcapkit.protocols.application.http.protocol.HTTP"
       click h1 "application/httpv1.html#pcapkit.protocols.application.httpv1.protocol.HTTPv1"
       click h2 "application/httpv2.html#pcapkit.protocols.application.httpv2.protocol.HTTPv2"
       click FTP "application/ftp.html#pcapkit.protocols.application.ftp.protocol.FTP"
       click FTP_DATA "application/ftp_data.html#pcapkit.protocols.application.ftp_data.protocol.FTP_DATA"
       click IMAP "application/imap.html#pcapkit.protocols.application.imap.protocol.IMAP"
       click MQTT "application/mqtt.html#pcapkit.protocols.application.mqtt.protocol.MQTT"
       click MQTTv311 "application/mqttv311.html#pcapkit.protocols.application.mqttv311.protocol.MQTTv311"
       click MQTTv5 "application/mqttv5.html#pcapkit.protocols.application.mqttv5.protocol.MQTTv5"
       click NNTP "application/nntp.html#pcapkit.protocols.application.nntp.protocol.NNTP"
       click NTP "application/ntp.html#pcapkit.protocols.application.ntp.protocol.NTP"
       click NTPMessage "application/ntp_message.html#pcapkit.protocols.application.ntp_message.protocol.NTPMessage"
       click NTPControl "application/ntp_control.html#pcapkit.protocols.application.ntp_control.protocol.NTPControl"
       click OSPF "application/ospf.html#pcapkit.protocols.application.ospf.protocol.OSPF"
       click OSPFv1 "application/ospfv1.html#pcapkit.protocols.application.ospfv1.protocol.OSPFv1"
       click OSPFv2 "application/ospfv2.html#pcapkit.protocols.application.ospfv2.protocol.OSPFv2"
       click OSPFv3 "application/ospfv3.html#pcapkit.protocols.application.ospfv3.protocol.OSPFv3"
       click POP3 "application/pop3.html#pcapkit.protocols.application.pop3.protocol.POP3"
       click RADIUS "application/radius.html#pcapkit.protocols.application.radius.protocol.RADIUS"
       click RARP "application/rarp.html#pcapkit.protocols.application.rarp.protocol.RARP"
       click DRARP "application/drarp.html#pcapkit.protocols.application.drarp.protocol.DRARP"
       click RSerPool "application/rserpool.html#pcapkit.protocols.application.rserpool.protocol.RSerPool"
       click ASAP "application/asap.html#pcapkit.protocols.application.asap.protocol.ASAP"
       click ENRP "application/enrp.html#pcapkit.protocols.application.enrp.protocol.ENRP"
       click SIMCO "application/simco.html#pcapkit.protocols.application.simco.protocol.SIMCO"
       click SMTP "application/smtp.html#pcapkit.protocols.application.smtp.protocol.SMTP"
       click SNMP "application/snmp.html#pcapkit.protocols.application.snmp.protocol.SNMP"
       click SNMPv1 "application/snmpv1.html#pcapkit.protocols.application.snmpv1.protocol.SNMPv1"
       click SNMPv2c "application/snmpv2c.html#pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c"
       click SNMPv3 "application/snmpv3.html#pcapkit.protocols.application.snmpv3.protocol.SNMPv3"
       click SSH "application/ssh.html#pcapkit.protocols.application.ssh.protocol.SSH"
       click SSL "application/ssl.html#pcapkit.protocols.application.ssl.protocol.SSL"
       click SSLv2 "application/sslv2.html#pcapkit.protocols.application.sslv2.protocol.SSLv2"
       click TLS "application/tls.html#pcapkit.protocols.application.tls.protocol.TLS"
       click SSLv3 "application/sslv3.html#pcapkit.protocols.application.sslv3.protocol.SSLv3"
       click DTLS "application/dtls.html#pcapkit.protocols.application.dtls.protocol.DTLS"
       click STP "application/stp.html#pcapkit.protocols.application.stp.protocol.STP"
       click STPv0 "application/stpv0.html#pcapkit.protocols.application.stpv0.protocol.STPv0"
       click RSTP "application/rstp.html#pcapkit.protocols.application.rstp.protocol.RSTP"
       click MSTP "application/mstp.html#pcapkit.protocols.application.mstp.protocol.MSTP"
       click TALI "application/tali.html#pcapkit.protocols.application.tali.protocol.TALI"
       click TALIv1 "application/taliv1.html#pcapkit.protocols.application.taliv1.protocol.TALIv1"
       click TALIv2 "application/taliv2.html#pcapkit.protocols.application.taliv2.protocol.TALIv2"
       click Raw "misc/raw.html#pcapkit.protocols.misc.raw.protocol.Raw"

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
