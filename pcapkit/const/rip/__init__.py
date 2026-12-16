# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.rip.protocol.RIP` Constant Enumerations
====================================================================================

.. module:: pcapkit.const.rip

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.rip.protocol.RIP` implementations,
:class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1`,
:class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2` and
:class:`~pcapkit.protocols.application.ripng.protocol.RIPng`. Available enumerations
include:

.. list-table::

   * - :class:`RIP_Command <pcapkit.const.rip.command.Command>`
     - RIP Commands [*]_
   * - :class:`RIP_AddressFamily <pcapkit.const.rip.address_family.AddressFamily>`
     - RIP Address Family Identifiers [*]_
   * - :class:`RIP_Authentication <pcapkit.const.rip.authentication.Authentication>`
     - RIP Authentication Types [*]_
   * - :class:`RIP_RIPngCommand <pcapkit.const.rip.ripng_command.RIPngCommand>`
     - RIPng Commands [*]_

.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-1
.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-3
.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-4
.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-5

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.rip.address_family import AddressFamily as RIP_AddressFamily
    from pcapkit.const.rip.authentication import Authentication as RIP_Authentication
    from pcapkit.const.rip.command import Command as RIP_Command
    from pcapkit.const.rip.ripng_command import RIPngCommand as RIP_RIPngCommand

__all__ = ['RIP_Command', 'RIP_AddressFamily', 'RIP_Authentication', 'RIP_RIPngCommand']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'RIP_Command': ('command', 'Command'),
    'RIP_AddressFamily': ('address_family', 'AddressFamily'),
    'RIP_Authentication': ('authentication', 'Authentication'),
    'RIP_RIPngCommand': ('ripng_command', 'RIPngCommand'),
})
