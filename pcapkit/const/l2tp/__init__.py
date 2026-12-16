# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` Constant Enumerations
===============================================================================

.. module:: pcapkit.const.l2tp

This module contains all constant enumerations of
:class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`L2TP_SublayerType <pcapkit.const.l2tp.sublayer_type.SublayerType>`
     - L2-Specific Sublayer Types
   * - :class:`L2TP_Type <pcapkit.const.l2tp.type.Type>`
     - L2TP Types

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.l2tp.sublayer_type import SublayerType as L2TP_SublayerType
    from pcapkit.const.l2tp.type import Type as L2TP_Type

__all__ = ['L2TP_SublayerType', 'L2TP_Type']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'L2TP_SublayerType': ('sublayer_type', 'SublayerType'),
    'L2TP_Type': ('type', 'Type'),
})
