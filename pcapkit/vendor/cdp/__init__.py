# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.cdp.protocol.CDP` Vendor Crawlers
==============================================================================

.. module:: pcapkit.vendor.cdp

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.cdp.protocol.CDP` implementations.
Available vendor crawlers include:

.. list-table::

   * - :class:`CDP_TLVType <pcapkit.vendor.cdp.tlv_type.TLVType>`
     - CDP TLV Types

The crawler does not crawl, so it reads a ``DATA`` literal instead of fetching
a URL, the shape :mod:`pcapkit.vendor.linux.arphrd` takes
(:ref:`const-vendor-pairing`). No registry publishes the types; they are those
of the CDP Packet Format section of Cisco's *LAN Products Frame Formats*.

.. versionadded:: 1.13.0

"""

from pcapkit.vendor.cdp.tlv_type import TLVType as CDP_TLVType

__all__ = ['CDP_TLVType']
