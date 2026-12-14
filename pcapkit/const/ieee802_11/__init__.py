# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11` Constant Enumerations
===========================================================================================

.. module:: pcapkit.const.ieee802_11

This module contains all constant enumerations of
:class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11` implementations: the frame types and subtypes of :ieee:`802.11-2020`, Table 9-1,
*Valid type and subtype combinations*, and the Element IDs and Element ID
Extensions of its Table 9-92, as the IEEE 802.11 ANA database allocates them.
Available enumerations include:

.. list-table::

   * - :class:`IEEE802_11_Type <pcapkit.const.ieee802_11.type.Type>`
     - Frame Types
   * - :class:`IEEE802_11_ManagementSubtype <pcapkit.const.ieee802_11.management_subtype.ManagementSubtype>`
     - Management Frame Subtypes
   * - :class:`IEEE802_11_ControlSubtype <pcapkit.const.ieee802_11.control_subtype.ControlSubtype>`
     - Control Frame Subtypes
   * - :class:`IEEE802_11_DataSubtype <pcapkit.const.ieee802_11.data_subtype.DataSubtype>`
     - Data Frame Subtypes
   * - :class:`IEEE802_11_ExtensionSubtype <pcapkit.const.ieee802_11.extension_subtype.ExtensionSubtype>`
     - Extension Frame Subtypes
   * - :class:`IEEE802_11_ElementID <pcapkit.const.ieee802_11.element_id.ElementID>`
     - Element IDs
   * - :class:`IEEE802_11_ElementIDExtension <pcapkit.const.ieee802_11.element_id_extension.ElementIDExtension>`
     - Element ID Extensions

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.ieee802_11.control_subtype import ControlSubtype as IEEE802_11_ControlSubtype
    from pcapkit.const.ieee802_11.data_subtype import DataSubtype as IEEE802_11_DataSubtype
    from pcapkit.const.ieee802_11.element_id import ElementID as IEEE802_11_ElementID
    from pcapkit.const.ieee802_11.element_id_extension import \
        ElementIDExtension as IEEE802_11_ElementIDExtension
    from pcapkit.const.ieee802_11.extension_subtype import \
        ExtensionSubtype as IEEE802_11_ExtensionSubtype
    from pcapkit.const.ieee802_11.management_subtype import \
        ManagementSubtype as IEEE802_11_ManagementSubtype
    from pcapkit.const.ieee802_11.type import Type as IEEE802_11_Type

__all__ = [
    'IEEE802_11_Type', 'IEEE802_11_ManagementSubtype', 'IEEE802_11_ControlSubtype',
    'IEEE802_11_DataSubtype', 'IEEE802_11_ExtensionSubtype',
    'IEEE802_11_ElementID', 'IEEE802_11_ElementIDExtension',
]

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'IEEE802_11_Type': ('type', 'Type'),
    'IEEE802_11_ManagementSubtype': ('management_subtype', 'ManagementSubtype'),
    'IEEE802_11_ControlSubtype': ('control_subtype', 'ControlSubtype'),
    'IEEE802_11_DataSubtype': ('data_subtype', 'DataSubtype'),
    'IEEE802_11_ExtensionSubtype': ('extension_subtype', 'ExtensionSubtype'),
    'IEEE802_11_ElementID': ('element_id', 'ElementID'),
    'IEEE802_11_ElementIDExtension': ('element_id_extension', 'ElementIDExtension'),
})
