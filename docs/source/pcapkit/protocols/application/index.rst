Application Layer
=================

.. module:: pcapkit.protocols.application

:mod:`pcapkit.protocols.application` holds the application layer protocols. A
protocol's layer is decided by function rather than encapsulation; see
:doc:`/contributing/conventions/protocol-layer-placement`.

.. toctree::
   :maxdepth: 1

   application
   ap
   s1ap
   rua
   hnbap
   nbap
   x2ap
   sabp
   rna
   m2ap
   m3ap
   xwap
   ngap
   xnap
   f1ap
   e1ap
   e2ap
   bgp
   bgpv1
   bgpv2
   bgpv3
   bgpv4
   cdp
   ddp
   dhcp
   bootp
   dhcpv4
   dhcpv6
   dns
   forces
   http
   httpv1
   httpv2
   ftp
   ftp_data
   imap
   mqtt
   mqttv311
   mqttv5
   nntp
   ntp
   ntp_message
   ntp_control
   ospf
   ospfv1
   ospfv2
   ospfv3
   pop3
   radius
   rarp
   drarp
   rip
   ripv1
   ripv2
   ripng
   rserpool
   asap
   enrp
   rsvp
   simco
   smtp
   snmp
   snmpv1
   snmpv2c
   snmpv3
   ssh
   ssl
   sslv2
   tls
   sslv3
   dtls
   stp
   stpv0
   rstp
   mstp
   tali
   taliv1
   taliv2

.. todo::

   Implement BFD, IKE, Kerberos, LACP, LDAP, LLDP,
   mDNS and LLMNR, NetBIOS, ONC/RPC, RTP, SIP,
   SMB, SSDP, syslog, Telnet, VRRP and XMPP, and
   decode OSPF's packet bodies; :doc:`/contributing/pep` gives each its issue.

Protocol Registry
-----------------

.. data:: APPTYPE
   :module: pcapkit.protocols.application

   alias of :class:`pcapkit.const.reg.apptype.apptype.AppType`
