=====================
BGP-1 Vendor Crawlers
=====================

.. module:: pcapkit.vendor.bgpv1

.. list-table::

   * - :class:`BGPv1_MessageType <pcapkit.vendor.bgpv1.message_type.MessageType>`
     - BGP-1 Message Types [*]_
   * - :class:`BGPv1_Opcode <pcapkit.vendor.bgpv1.opcode.Opcode>`
     - BGP-1 NOTIFICATION Opcodes [*]_
   * - :class:`BGPv1_UpdateError <pcapkit.vendor.bgpv1.update_error.UpdateError>`
     - BGP-1 Update Error Subcodes [*]_

.. note::

   These crawlers do not crawl. Their source is :rfc:`1105`, whose codes the IANA
   registries of BGP-4 do not keep, so the data is maintained by hand in the
   ``DATA`` mapping of each module, and the classes define no ``LINK``.

.. versionadded:: 1.13.0

BGP-1 Message Types
===================

.. module:: pcapkit.vendor.bgpv1.message_type

Generates :class:`pcapkit.const.bgpv1.message_type.MessageType`.

.. autoclass:: pcapkit.vendor.bgpv1.message_type.MessageType
   :members: FLAG
   :show-inheritance:

BGP-1 NOTIFICATION Opcodes
==========================

.. module:: pcapkit.vendor.bgpv1.opcode

Generates :class:`pcapkit.const.bgpv1.opcode.Opcode`.

.. autoclass:: pcapkit.vendor.bgpv1.opcode.Opcode
   :members: FLAG
   :show-inheritance:

BGP-1 Update Error Subcodes
===========================

.. module:: pcapkit.vendor.bgpv1.update_error

Generates :class:`pcapkit.const.bgpv1.update_error.UpdateError`.

.. autoclass:: pcapkit.vendor.bgpv1.update_error.UpdateError
   :members: FLAG
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://datatracker.ietf.org/doc/html/rfc1105#section-3.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1105#section-3.5
.. [*] https://datatracker.ietf.org/doc/html/rfc1105#section-3.5
