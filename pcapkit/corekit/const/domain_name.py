# -*- coding: utf-8 -*-
"""Domain Name Constants
===========================

.. module:: pcapkit.corekit.const.domain_name

:mod:`pcapkit.corekit.const.domain_name` holds the domain name values the RFCs
fix and that code beyond DNS itself reads: the domain name codec of
:mod:`pcapkit.corekit.schema.domain_name`, DHCP's Domain Search option,
ICMPv4's Domain Name Reply, and ICMPv6's Trust Anchor and DNS Search List
options and Node Information names (:issue:`3520`). It is the one home of each
value (:issue:`1739`), and none is configurable. It is one topic of
:mod:`pcapkit.corekit.const`; see :ref:`utilities-or-corekit`.

.. versionadded:: 1.9.0

   Moved here from ``pcapkit.protocols.application.dns.const`` (:issue:`2934`).

"""
from __future__ import annotations

__all__ = ['POINTER_LIMIT', 'NAME_LIMIT']

#: Largest offset a compression pointer can carry, in its 14 bits
#: (:rfc:`1035#section-4.1.4`).
POINTER_LIMIT = 0x3FFF

#: Longest domain name, in octets, its label octets and label length octets
#: counted, the root's included (:rfc:`1035#section-2.3.4`, :rfc:`1035#section-3.1`).
NAME_LIMIT = 255
