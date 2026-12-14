# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` Vendor Crawlers
===========================================================================

.. module:: pcapkit.vendor.eapol

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` implementations.
Available vendor crawlers include:

.. list-table::

   * - :class:`EAPOL_PacketType <pcapkit.vendor.eapol.packet_type.PacketType>`
     - EAPOL Packet Types

The crawler does not crawl, so it reads a ``DATA`` literal instead of fetching a
URL, the shape :mod:`pcapkit.vendor.linux.arphrd` takes
(:ref:`const-vendor-pairing`). The values are fixed by the text of
:ieee:`802.1X-2020` clause 11.3, which no registry publishes. They agree with
Wireshark's ``packet-eapol.c`` and Scapy's ``eap.py``, and with hostapd's
``eapol_common.h`` as far as it goes.

"""

from pcapkit.vendor.eapol.packet_type import PacketType as EAPOL_PacketType

__all__ = ['EAPOL_PacketType']
