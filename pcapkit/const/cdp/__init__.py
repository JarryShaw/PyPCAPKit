# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.cdp.protocol.CDP` Constant Enumerations
====================================================================================

.. module:: pcapkit.const.cdp

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.cdp.protocol.CDP` implementations.
Available enumerations include:

.. list-table::

   * - :class:`CDP_TLVType <pcapkit.const.cdp.tlv_type.TLVType>`
     - CDP TLV Types

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.cdp.tlv_type import TLVType as CDP_TLVType

__all__ = ['CDP_TLVType']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'CDP_TLVType': ('tlv_type', 'TLVType'),
})
