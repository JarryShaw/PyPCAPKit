# -*- coding: utf-8 -*-
"""Ethernet Frame Constants
==============================

.. module:: pcapkit.corekit.const.ethernet_frame

:mod:`pcapkit.corekit.const.ethernet_frame` holds the Ethernet payload length the
standard fixes and that VLAN reads as well as Ethernet. It is one topic of
:mod:`pcapkit.corekit.const`; see :ref:`utilities-or-corekit`.

.. versionadded:: 1.13.0

"""

__all__ = ['ETHERNET_MIN_PAYLOAD_LEN']

#: Octets an Ethernet frame pads its payload to, its minimum frame of 64
#: octets less its header and FCS (:ieee:`802.3-2022` §3.2.7). A VLAN tag's
#: payload is padded to it as well; both hand it on as ``padded_to``
#: (:issue:`4323`).
ETHERNET_MIN_PAYLOAD_LEN = 46
