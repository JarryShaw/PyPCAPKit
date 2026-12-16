# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.mpls.protocol.MPLS` Constant Enumerations
===============================================================================

.. module:: pcapkit.const.mpls

This module contains all constant enumerations of
:class:`~pcapkit.protocols.link.mpls.protocol.MPLS` implementations. Available
enumerations include:

.. list-table::

   * - :class:`MPLS_Label <pcapkit.const.mpls.label.Label>`
     - Base Special-Purpose MPLS Label Values [*]_
   * - :class:`MPLS_ExtendedLabel <pcapkit.const.mpls.extended_label.ExtendedLabel>`
     - Extended Special-Purpose MPLS Label Values [*]_

.. [*] https://www.iana.org/assignments/mpls-label-values/mpls-label-values.xhtml#special-purpose
.. [*] https://www.iana.org/assignments/mpls-label-values/mpls-label-values.xhtml#extended

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.mpls.extended_label import ExtendedLabel as MPLS_ExtendedLabel
    from pcapkit.const.mpls.label import Label as MPLS_Label

__all__ = ['MPLS_Label', 'MPLS_ExtendedLabel']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'MPLS_Label': ('label', 'Label'),
    'MPLS_ExtendedLabel': ('extended_label', 'ExtendedLabel'),
})
