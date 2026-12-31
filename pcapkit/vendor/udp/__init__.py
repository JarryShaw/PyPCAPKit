# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.transport.udp.protocol.UDP` Vendor Crawlers
============================================================================

.. module:: pcapkit.vendor.udp

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.transport.udp.protocol.UDP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`UDP_Option <pcapkit.vendor.udp.option.Option>`
     - UDP Option Kind Numbers [*]_

.. [*] https://www.iana.org/assignments/udp/udp.xhtml#udp-options

.. versionadded:: 1.13.0

"""

from pcapkit.vendor.udp.option import Option as UDP_Option

__all__ = ['UDP_Option']
