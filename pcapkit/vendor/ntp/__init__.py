# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.ntp.protocol.NTP` Vendor Crawlers
==============================================================================

.. module:: pcapkit.vendor.ntp

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.ntp.protocol.NTP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`NTP_LeapIndicator <pcapkit.vendor.ntp.leap_indicator.LeapIndicator>`
     - NTP Leap Indicator [*]_
   * - :class:`NTP_Mode <pcapkit.vendor.ntp.mode.Mode>`
     - NTP Association Modes [*]_
   * - :class:`NTP_ReferenceID <pcapkit.vendor.ntp.reference_id.ReferenceID>`
     - NTP Reference Identifier Codes [*]_
   * - :class:`NTP_KissCode <pcapkit.vendor.ntp.kiss_code.KissCode>`
     - NTP Kiss-o'-Death Codes [*]_
   * - :class:`NTP_ExtensionField <pcapkit.vendor.ntp.extension_field.ExtensionField>`
     - NTP Extension Field Types [*]_
   * - :class:`NTP_ControlOpcode <pcapkit.vendor.ntp.control_opcode.ControlOpcode>`
     - NTP Control Message Operation Codes [*]_

.. [*] https://www.rfc-editor.org/rfc/rfc5905#section-7.3
.. [*] https://www.rfc-editor.org/rfc/rfc5905#section-7.3
.. [*] https://www.iana.org/assignments/ntp-parameters/ntp-parameters.xhtml#ntp-parameters-1
.. [*] https://www.iana.org/assignments/ntp-parameters/ntp-parameters.xhtml#ntp-parameters-2
.. [*] https://www.iana.org/assignments/ntp-parameters/ntp-parameters.xhtml#ntp-parameters-3
.. [*] https://www.rfc-editor.org/rfc/rfc9327#section-2

"""

from pcapkit.vendor.ntp.control_opcode import ControlOpcode as NTP_ControlOpcode
from pcapkit.vendor.ntp.extension_field import ExtensionField as NTP_ExtensionField
from pcapkit.vendor.ntp.kiss_code import KissCode as NTP_KissCode
from pcapkit.vendor.ntp.leap_indicator import LeapIndicator as NTP_LeapIndicator
from pcapkit.vendor.ntp.mode import Mode as NTP_Mode
from pcapkit.vendor.ntp.reference_id import ReferenceID as NTP_ReferenceID

__all__ = ['NTP_LeapIndicator', 'NTP_Mode', 'NTP_ReferenceID', 'NTP_KissCode',
           'NTP_ExtensionField', 'NTP_ControlOpcode']
