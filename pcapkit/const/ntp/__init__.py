# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.ntp.protocol.NTP` Constant Enumerations
====================================================================================

.. module:: pcapkit.const.ntp

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.ntp.protocol.NTP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`NTP_LeapIndicator <pcapkit.const.ntp.leap_indicator.LeapIndicator>`
     - NTP Leap Indicator [*]_
   * - :class:`NTP_Mode <pcapkit.const.ntp.mode.Mode>`
     - NTP Association Modes [*]_
   * - :class:`NTP_ReferenceID <pcapkit.const.ntp.reference_id.ReferenceID>`
     - NTP Reference Identifier Codes [*]_
   * - :class:`NTP_KissCode <pcapkit.const.ntp.kiss_code.KissCode>`
     - NTP Kiss-o'-Death Codes [*]_
   * - :class:`NTP_ExtensionField <pcapkit.const.ntp.extension_field.ExtensionField>`
     - NTP Extension Field Types [*]_
   * - :class:`NTP_ControlOpcode <pcapkit.const.ntp.control_opcode.ControlOpcode>`
     - NTP Control Message Operation Codes [*]_

.. [*] https://www.rfc-editor.org/rfc/rfc5905#section-7.3
.. [*] https://www.rfc-editor.org/rfc/rfc5905#section-7.3
.. [*] https://www.iana.org/assignments/ntp-parameters/ntp-parameters.xhtml#ntp-parameters-1
.. [*] https://www.iana.org/assignments/ntp-parameters/ntp-parameters.xhtml#ntp-parameters-2
.. [*] https://www.iana.org/assignments/ntp-parameters/ntp-parameters.xhtml#ntp-parameters-3
.. [*] https://www.rfc-editor.org/rfc/rfc9327#section-2

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.ntp.control_opcode import ControlOpcode as NTP_ControlOpcode
    from pcapkit.const.ntp.extension_field import ExtensionField as NTP_ExtensionField
    from pcapkit.const.ntp.kiss_code import KissCode as NTP_KissCode
    from pcapkit.const.ntp.leap_indicator import LeapIndicator as NTP_LeapIndicator
    from pcapkit.const.ntp.mode import Mode as NTP_Mode
    from pcapkit.const.ntp.reference_id import ReferenceID as NTP_ReferenceID

__all__ = ['NTP_LeapIndicator', 'NTP_Mode', 'NTP_ReferenceID', 'NTP_KissCode',
           'NTP_ExtensionField', 'NTP_ControlOpcode']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'NTP_LeapIndicator': ('leap_indicator', 'LeapIndicator'),
    'NTP_Mode': ('mode', 'Mode'),
    'NTP_ReferenceID': ('reference_id', 'ReferenceID'),
    'NTP_KissCode': ('kiss_code', 'KissCode'),
    'NTP_ExtensionField': ('extension_field', 'ExtensionField'),
    'NTP_ControlOpcode': ('control_opcode', 'ControlOpcode'),
})
