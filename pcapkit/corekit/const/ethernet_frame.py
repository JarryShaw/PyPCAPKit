# -*- coding: utf-8 -*-
"""Ethernet Frame Constants
==============================

.. module:: pcapkit.corekit.const.ethernet_frame

:mod:`pcapkit.corekit.const.ethernet_frame` holds the Ethernet payload lengths the
standard fixes and that VLAN reads as well as Ethernet. It is one topic of
:mod:`pcapkit.corekit.const`; see :ref:`utilities-or-corekit`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

__all__ = ['ETHERNET_MIN_PAYLOAD_LEN', 'LENGTH_MAX']

#: Octets an Ethernet frame pads its payload to, its minimum frame of 64
#: octets less its header and FCS (:ieee:`802.3-2022` §3.2.8). A VLAN tag's
#: payload is padded to it as well; both hand it on as ``padded_to``
#: (:issue:`4323`).
ETHERNET_MIN_PAYLOAD_LEN = 46

#: Largest value of the Length/Type field that is a length, the number of
#: octets of MAC client data, rather than an EtherType (:ieee:`802.3-2022`
#: §3.2.6). An EtherType is ``0x0600`` or more, and the values between are
#: neither. A VLAN tag's Length/Type field reads the same (:issue:`4424`).
LENGTH_MAX = 0x05DC
