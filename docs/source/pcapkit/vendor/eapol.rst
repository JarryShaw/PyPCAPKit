===============================================================================
:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` Vendor Crawlers
===============================================================================

.. module:: pcapkit.vendor.eapol

.. list-table::

   * - :class:`EAPOL_PacketType <pcapkit.vendor.eapol.packet_type.PacketType>`
     - EAPOL Packet Types

.. note::

   This crawler does not crawl, so it reads a ``DATA`` literal and defines no
   ``LINK`` (:ref:`const-vendor-pairing`). The values are fixed by the text of
   :ieee:`802.1X-2020` clause 11.3, which no registry publishes; they agree with
   Wireshark's ``packet-eapol.c``, Scapy's ``eap.py`` and, as far as it goes,
   hostapd's ``eapol_common.h``.

.. versionadded:: 1.12.0

EAPOL Packet Types
==================

.. module:: pcapkit.vendor.eapol.packet_type

Generates :class:`pcapkit.const.eapol.packet_type.PacketType`.

.. autoclass:: pcapkit.vendor.eapol.packet_type.PacketType
   :members: FLAG, PROTO_DEST
   :show-inheritance:

.. autodata:: pcapkit.vendor.eapol.packet_type.DATA
   :no-value:
