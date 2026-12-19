Internet Layer
==============

.. module:: pcapkit.protocols.internet

:mod:`pcapkit.protocols.internet` holds the internet layer protocols.

.. toctree::
   :maxdepth: 1

   internet
   ip
   ipv4
   ipv6
   ipv6_ext
   ipv6_frag
   ipv6_opts
   ipv6_route
   hopopt
   ipv6_option
   mh
   shim6
   ipsec
   ah
   esp
   icmp
   icmpv4
   icmpv6
   hip
   igmp
   igmpv1
   igmpv2
   igmpv3
   ipx

.. todo::

   Decode Shim6's Keepalive, Probe and Error messages, and split IPv6's Traffic
   Class into DSCP and ECN; :doc:`/contributing/pep` gives each its issue.

Protocol Registry
-----------------

.. data:: ETHERTYPE
   :module: pcapkit.protocols.internet

   alias of :class:`pcapkit.const.reg.ethertype.EtherType`
