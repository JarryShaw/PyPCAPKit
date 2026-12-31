# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.transport.udp.protocol.UDP` Constant Enumerations
==================================================================================

.. module:: pcapkit.const.udp

This module contains all constant enumerations of
:class:`~pcapkit.protocols.transport.udp.protocol.UDP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`UDP_Option <pcapkit.const.udp.option.Option>`
     - UDP Option Kind Numbers [*]_

.. [*] https://www.iana.org/assignments/udp/udp.xhtml#udp-options

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.udp.option import Option as UDP_Option

__all__ = ['UDP_Option']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'UDP_Option': ('option', 'Option'),
})
