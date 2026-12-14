# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11` Vendor Crawlers
=====================================================================================

.. module:: pcapkit.vendor.ieee802_11

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11` implementations.
Available vendor crawlers include:

.. list-table::

   * - :class:`IEEE802_11_Type <pcapkit.vendor.ieee802_11.type.Type>`
     - Frame Types
   * - :class:`IEEE802_11_ManagementSubtype <pcapkit.vendor.ieee802_11.management_subtype.ManagementSubtype>`
     - Management Frame Subtypes
   * - :class:`IEEE802_11_ControlSubtype <pcapkit.vendor.ieee802_11.control_subtype.ControlSubtype>`
     - Control Frame Subtypes
   * - :class:`IEEE802_11_DataSubtype <pcapkit.vendor.ieee802_11.data_subtype.DataSubtype>`
     - Data Frame Subtypes
   * - :class:`IEEE802_11_ExtensionSubtype <pcapkit.vendor.ieee802_11.extension_subtype.ExtensionSubtype>`
     - Extension Frame Subtypes
   * - :class:`IEEE802_11_ElementID <pcapkit.vendor.ieee802_11.element_id.ElementID>`
     - Element IDs
   * - :class:`IEEE802_11_ElementIDExtension <pcapkit.vendor.ieee802_11.element_id_extension.ElementIDExtension>`
     - Element ID Extensions

None of these crawlers crawls. Neither IEEE nor IANA publishes these values as
a table a crawler can read, so each crawler reads a ``DATA`` literal instead of
fetching a URL, the shape :mod:`pcapkit.vendor.linux.arphrd` takes
(:ref:`const-vendor-pairing`).

:ieee:`802.11-2020` assigns the frame type and subtype values in Table 9-1,
*Valid type and subtype combinations*, of the standard's text. Each of those
``DATA`` is transcribed row for row from the table on Wikipedia's *802.11 frame
types* page [#types]_, revision 1369762968, which reproduces Table 9-1 with the
Trigger frame of :ieee:`802.11ax-2021` and cites both. Its spelling is kept as
written, less the footnote marker after ``Trigger``. The values agree with the
Linux kernel's ``include/linux/ieee80211.h`` for every subtype both name.

The IEEE 802.11 Working Group's Assigned Numbers Authority keeps the Element ID
and Element ID Extension values in its ANA database, document 11-11/0270, a
spreadsheet [#ana]_. Those ``DATA`` are transcribed from its revision 88, less
the departures a comment marks in each. Every value Wireshark's
``packet-ieee80211.c`` or the Linux kernel's ``include/linux/ieee80211.h`` names
is allocated there, but for FH Parameter Set, 2, and Hopping Pattern Parameters
and Table, 8 and 9, which IEEE P802.11REVmc removed, and Association Comeback
Time, 77, which TGme freed and only Linux names.

.. [#types] https://en.wikipedia.org/w/index.php?title=802.11_frame_types&oldid=1369762968
.. [#ana] https://mentor.ieee.org/802.11/dcn/11/11-11-0270-88-0000-ana-database.xls

"""

from pcapkit.vendor.ieee802_11.control_subtype import ControlSubtype as IEEE802_11_ControlSubtype
from pcapkit.vendor.ieee802_11.data_subtype import DataSubtype as IEEE802_11_DataSubtype
from pcapkit.vendor.ieee802_11.element_id import ElementID as IEEE802_11_ElementID
from pcapkit.vendor.ieee802_11.element_id_extension import \
    ElementIDExtension as IEEE802_11_ElementIDExtension
from pcapkit.vendor.ieee802_11.extension_subtype import \
    ExtensionSubtype as IEEE802_11_ExtensionSubtype
from pcapkit.vendor.ieee802_11.management_subtype import \
    ManagementSubtype as IEEE802_11_ManagementSubtype
from pcapkit.vendor.ieee802_11.type import Type as IEEE802_11_Type

__all__ = [
    'IEEE802_11_Type', 'IEEE802_11_ManagementSubtype', 'IEEE802_11_ControlSubtype',
    'IEEE802_11_DataSubtype', 'IEEE802_11_ExtensionSubtype',
    'IEEE802_11_ElementID', 'IEEE802_11_ElementIDExtension',
]
