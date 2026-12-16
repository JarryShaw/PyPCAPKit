# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.eap.protocol.EAP` Constant Enumerations
=============================================================================

.. module:: pcapkit.const.eap

This module contains all constant enumerations of
:class:`~pcapkit.protocols.link.eap.protocol.EAP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`EAP_Code <pcapkit.const.eap.code.Code>`
     - EAP Packet Codes [*]_
   * - :class:`EAP_MethodType <pcapkit.const.eap.method_type.MethodType>`
     - EAP Method Types [*]_

.. [*] https://www.iana.org/assignments/eap-numbers/eap-numbers.xhtml#eap-numbers-1
.. [*] https://www.iana.org/assignments/eap-numbers/eap-numbers.xhtml#eap-numbers-4

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.eap.code import Code as EAP_Code
    from pcapkit.const.eap.method_type import MethodType as EAP_MethodType

__all__ = ['EAP_Code', 'EAP_MethodType']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'EAP_Code': ('code', 'Code'),
    'EAP_MethodType': ('method_type', 'MethodType'),
})
