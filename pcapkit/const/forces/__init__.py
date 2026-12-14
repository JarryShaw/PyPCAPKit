# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.forces.protocol.ForCES` Constant Enumerations
==========================================================================================

.. module:: pcapkit.const.forces

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.forces.protocol.ForCES` implementations.
Available enumerations include:

.. list-table::

   * - :class:`ForCES_MessageType <pcapkit.const.forces.message_type.MessageType>`
     - ForCES Message Types [*]_
   * - :class:`ForCES_TLVType <pcapkit.const.forces.tlv_type.TLVType>`
     - ForCES TLV Types [*]_
   * - :class:`ForCES_OperTLVType <pcapkit.const.forces.oper_tlv_type.OperTLVType>`
     - ForCES OPER-TLV Types [*]_

.. [*] https://www.iana.org/assignments/forces/forces.xhtml#message-types
.. [*] https://www.iana.org/assignments/forces/forces.xhtml#tlv-types
.. [*] https://www.iana.org/assignments/forces/forces.xhtml#oper-tlv-types

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.forces.message_type import MessageType as ForCES_MessageType
    from pcapkit.const.forces.oper_tlv_type import OperTLVType as ForCES_OperTLVType
    from pcapkit.const.forces.tlv_type import TLVType as ForCES_TLVType

__all__ = ['ForCES_MessageType', 'ForCES_TLVType', 'ForCES_OperTLVType']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'ForCES_MessageType': ('message_type', 'MessageType'),
    'ForCES_TLVType': ('tlv_type', 'TLVType'),
    'ForCES_OperTLVType': ('oper_tlv_type', 'OperTLVType'),
})
