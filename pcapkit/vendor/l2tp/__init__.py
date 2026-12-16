# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` Vendor Crawlers
=========================================================================

.. module:: pcapkit.vendor.l2tp

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`L2TP_SublayerType <pcapkit.vendor.l2tp.sublayer_type.SublayerType>`
     - L2-Specific Sublayer Types
   * - :class:`L2TP_Type <pcapkit.vendor.l2tp.type.Type>`
     - L2TP Types

"""

from pcapkit.vendor.l2tp.sublayer_type import SublayerType as L2TP_SublayerType
from pcapkit.vendor.l2tp.type import Type as L2TP_Type

__all__ = ['L2TP_SublayerType', 'L2TP_Type']
