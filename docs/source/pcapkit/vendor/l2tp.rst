=========================================================================
:class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` Vendor Crawlers
=========================================================================

.. module:: pcapkit.vendor.l2tp

.. list-table::

   * - :class:`L2TP_SublayerType <pcapkit.vendor.l2tp.sublayer_type.SublayerType>`
     - L2-Specific Sublayer Types
   * - :class:`L2TP_Type <pcapkit.vendor.l2tp.type.Type>`
     - L2TP Types

L2-Specific Sublayer Type
=========================

.. module:: pcapkit.vendor.l2tp.sublayer_type

.. versionadded:: 1.12.0

Generates :class:`pcapkit.const.l2tp.sublayer_type.SublayerType`.

.. autoclass:: pcapkit.vendor.l2tp.sublayer_type.SublayerType
   :members: FLAG, LINK
   :show-inheritance:

L2TP Type
=========

.. module:: pcapkit.vendor.l2tp.type

Generates :class:`pcapkit.const.l2tp.type.Type`.

.. autoclass:: pcapkit.vendor.l2tp.type.Type
   :members: FLAG
   :show-inheritance:
