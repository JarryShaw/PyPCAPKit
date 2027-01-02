# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.mpls.protocol.MPLS` Vendor Crawlers
=========================================================================

.. module:: pcapkit.vendor.mpls

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.link.mpls.protocol.MPLS` implementations. Available
enumerations include:

.. list-table::

   * - :class:`MPLS_Label <pcapkit.vendor.mpls.label.Label>`
     - Base Special-Purpose MPLS Label Values [*]_
   * - :class:`MPLS_ExtendedLabel <pcapkit.vendor.mpls.extended_label.ExtendedLabel>`
     - Extended Special-Purpose MPLS Label Values [*]_

.. [*] https://www.iana.org/assignments/mpls-label-values/mpls-label-values.xhtml#special-purpose
.. [*] https://www.iana.org/assignments/mpls-label-values/mpls-label-values.xhtml#extended

.. versionadded:: 1.13.0

"""

from pcapkit.vendor.mpls.extended_label import ExtendedLabel as MPLS_ExtendedLabel
from pcapkit.vendor.mpls.label import Label as MPLS_Label

__all__ = ['MPLS_Label', 'MPLS_ExtendedLabel']
