# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""BGP-3 Vendor Crawlers
===========================

.. module:: pcapkit.vendor.bgpv3

This module contains all vendor crawlers of BGP-3 (:rfc:`1267`). Available crawlers
include:

.. list-table::

   * - :class:`BGPv3_OpenMessageError <pcapkit.vendor.bgpv3.open_message_error.OpenMessageError>`
     - BGP-3 OPEN Message Error Subcodes [*]_

.. [*] https://datatracker.ietf.org/doc/html/rfc1267#section-4.5

.. versionadded:: 1.13.0

"""

from pcapkit.vendor.bgpv3.open_message_error import OpenMessageError as BGPv3_OpenMessageError

__all__ = ['BGPv3_OpenMessageError']
