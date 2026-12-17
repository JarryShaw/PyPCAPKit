============================================================================
:class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2` Vendor Crawlers
============================================================================

.. module:: pcapkit.vendor.bgpv2

.. list-table::

   * - :class:`BGPv2_MessageType <pcapkit.vendor.bgpv2.message_type.MessageType>`
     - BGP-2 Message Types [*]_
   * - :class:`BGPv2_PathAttribute <pcapkit.vendor.bgpv2.path_attribute.PathAttribute>`
     - BGP-2 Path Attributes [*]_
   * - :class:`BGPv2_ErrorCode <pcapkit.vendor.bgpv2.error_code.ErrorCode>`
     - BGP-2 Error Codes [*]_
   * - :class:`BGPv2_OpenMessageError <pcapkit.vendor.bgpv2.open_message_error.OpenMessageError>`
     - BGP-2 OPEN Message Error Subcodes [*]_
   * - :class:`BGPv2_UpdateMessageError <pcapkit.vendor.bgpv2.update_message_error.UpdateMessageError>`
     - BGP-2 UPDATE Message Error Subcodes [*]_

.. note::

   These crawlers do not crawl. Their source is :rfc:`1163`, whose codes the IANA
   registries of BGP-4 do not keep, so the data is maintained by hand in the
   ``DATA`` mapping of each module, and the classes define no ``LINK``.

.. versionadded:: 1.13.0

BGP-2 Message Types
===================

.. module:: pcapkit.vendor.bgpv2.message_type

Generates :class:`pcapkit.const.bgpv2.message_type.MessageType`.

.. autoclass:: pcapkit.vendor.bgpv2.message_type.MessageType
   :members: FLAG
   :show-inheritance:

BGP-2 Path Attributes
=====================

.. module:: pcapkit.vendor.bgpv2.path_attribute

Generates :class:`pcapkit.const.bgpv2.path_attribute.PathAttribute`.

.. autoclass:: pcapkit.vendor.bgpv2.path_attribute.PathAttribute
   :members: FLAG
   :show-inheritance:

BGP-2 Error Codes
=================

.. module:: pcapkit.vendor.bgpv2.error_code

Generates :class:`pcapkit.const.bgpv2.error_code.ErrorCode`.

.. autoclass:: pcapkit.vendor.bgpv2.error_code.ErrorCode
   :members: FLAG
   :show-inheritance:

BGP-2 OPEN Message Error Subcodes
=================================

.. module:: pcapkit.vendor.bgpv2.open_message_error

Generates :class:`pcapkit.const.bgpv2.open_message_error.OpenMessageError`.

.. autoclass:: pcapkit.vendor.bgpv2.open_message_error.OpenMessageError
   :members: FLAG
   :show-inheritance:

BGP-2 UPDATE Message Error Subcodes
===================================

.. module:: pcapkit.vendor.bgpv2.update_message_error

Generates :class:`pcapkit.const.bgpv2.update_message_error.UpdateMessageError`.

.. autoclass:: pcapkit.vendor.bgpv2.update_message_error.UpdateMessageError
   :members: FLAG
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-5
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.5
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.5
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.5
