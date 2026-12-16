Link Layer
==========

.. module:: pcapkit.protocols.link

:mod:`pcapkit.protocols.link` holds the link layer protocols.

.. versionremoved:: 1.5.0

   ``pcapkit.protocols.link.OSPF``, ``pcapkit.protocols.link.RARP`` and
   ``pcapkit.protocols.link.DRARP``, and ``OSPF`` and
   ``OSPF_CrytographicAuthentication`` in ``pcapkit.protocols.data.link`` and
   ``pcapkit.protocols.schema.link``, with no alias. The protocols moved to
   :mod:`pcapkit.protocols.application` (:issue:`719`); see
   :class:`~pcapkit.protocols.application.ospf.protocol.OSPF` and
   :class:`~pcapkit.protocols.application.rarp.protocol.RARP`.

.. toctree::
   :maxdepth: 1

   link
   ethernet
   eap
   eapol
   arp
   inarp
   frad
   gre
   ieee802_11
   l2tp
   l2f
   l2tpv2
   l2tpv3
   linux_sll
   linux_sll1
   linux_sll2
   llc
   loopback
   mpls
   netlink
   ppp
   pppoe
   radiotap
   snap
   vlan
   c_tag
   s_tag

.. todo::

   Implement FDDI, Geneve, VXLAN; :doc:`/contributing/pep` gives each its issue.

Protocol Registry
-----------------

.. data:: LINKTYPE
   :module: pcapkit.protocols.link

   alias of :class:`pcapkit.const.reg.linktype.LinkType`
