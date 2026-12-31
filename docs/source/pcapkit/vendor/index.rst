===============
Vendor Crawlers
===============

.. module:: pcapkit.vendor

The crawlers that generate :mod:`pcapkit.const`. They need the ``vendor`` extra,
``pip install "pypcapkit[vendor]"``.

.. versionchanged:: 1.5.0

   Without ``requests`` or ``beautifulsoup4``, importing this package succeeds
   but imports no crawler, where it used to raise. Reading a name in its
   ``__all__``, or :class:`~pcapkit.vendor.default.Vendor`, raises
   :exc:`ModuleNotFoundError` naming the missing packages and the extra
   (:issue:`1850`). Importing a crawler module directly, such as
   :mod:`pcapkit.vendor.reg`, still raises the missing package's own
   :exc:`ModuleNotFoundError`.

Crawler Implementations
=======================

.. toctree::
   :maxdepth: 2

   default

Protocol Numbers
----------------

.. toctree::
   :maxdepth: 2

   reg

Link Layer
----------

.. toctree::
   :maxdepth: 2

   arp
   eap
   eapol
   ieee802_11
   l2f
   l2tp
   linux
   llc
   mpls
   ppp
   pppoe
   radiotap
   vlan

Internet Layer
--------------

.. toctree::
   :maxdepth: 2

   esp
   hip
   icmp
   icmpv6
   igmp
   ipv4
   ipv6
   ipx
   mh

Transport Layer
---------------

.. toctree::
   :maxdepth: 2

   dccp
   sctp
   tcp
   udp

Application Layer
-----------------

.. toctree::
   :maxdepth: 2

   bgp
   bgpv1
   bgpv2
   bgpv3
   cdp
   dhcp
   dhcpv6
   dns
   e1ap
   e2ap
   f1ap
   forces
   ftp
   hnbap
   http
   imap
   m2ap
   m3ap
   mqtt
   nbap
   ngap
   nntp
   ntp
   ospf
   ospfv1
   pop3
   radius
   rip
   rna
   rserpool
   rsvp
   rua
   s1ap
   sabp
   smtp
   snmpv1
   snmpv2
   ssh
   sslv2
   stp
   tls
   x2ap
   xnap
   xwap

Miscellaneous
-------------

.. toctree::
   :maxdepth: 2

   pcapng

Command Line Tool
=================

.. module:: pcapkit.vendor.__main__

:program:`pcapkit-vendor` regenerates the constant enumerations.

.. code-block::

   usage: pcapkit-vendor [-h] [-V] ...

   update constant enumerations

   positional arguments:
     target         update targets, supply none to update all

   options:
     -h, --help     show this help message and exit
     -V, --version  show program's version number and exit

.. versionchanged:: 1.5.0

   Without ``requests`` or ``beautifulsoup4`` from the ``vendor`` extra,
   :program:`pcapkit-vendor` writes one line to standard error naming the
   missing packages and the extra to install, and exits with status ``1``
   before any target runs (:issue:`1850`). It used to fail with a traceback.
   ``--help`` and ``--version`` work without them.
