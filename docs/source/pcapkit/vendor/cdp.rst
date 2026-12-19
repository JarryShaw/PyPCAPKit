==============================================================================
:class:`~pcapkit.protocols.application.cdp.protocol.CDP` Vendor Crawlers
==============================================================================

.. module:: pcapkit.vendor.cdp

.. list-table::

   * - :class:`CDP_TLVType <pcapkit.vendor.cdp.tlv_type.TLVType>`
     - CDP TLV Types

.. note::

   This crawler does not crawl, so it reads a ``DATA`` literal and defines no
   ``LINK`` (:ref:`const-vendor-pairing`). No registry publishes the types; they
   are those of the CDP Packet Format section of Cisco's *LAN Products Frame
   Formats*.

.. versionadded:: 1.13.0

CDP TLV Types
=============

.. module:: pcapkit.vendor.cdp.tlv_type

Generates :class:`pcapkit.const.cdp.tlv_type.TLVType`.

.. autoclass:: pcapkit.vendor.cdp.tlv_type.TLVType
   :members: FLAG
   :show-inheritance:
