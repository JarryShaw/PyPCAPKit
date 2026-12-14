# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.ssh.protocol.SSH` Constant Enumerations
====================================================================================

.. module:: pcapkit.const.ssh

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.ssh.protocol.SSH` implementations. Available
enumerations include:

.. list-table::

   * - :class:`SSH_MessageNumber <pcapkit.const.ssh.message_number.MessageNumber>`
     - SSH Message Numbers [*]_

.. [*] https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml#ssh-parameters-1

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.ssh.message_number import MessageNumber as SSH_MessageNumber

__all__ = ['SSH_MessageNumber']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'SSH_MessageNumber': ('message_number', 'MessageNumber'),
})
