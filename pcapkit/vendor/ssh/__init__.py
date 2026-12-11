# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.ssh.protocol.SSH` Vendor Crawlers
==============================================================================

.. module:: pcapkit.vendor.ssh

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.ssh.protocol.SSH` implementations. Available
enumerations include:

.. list-table::

   * - :class:`SSH_MessageNumber <pcapkit.vendor.ssh.message_number.MessageNumber>`
     - SSH Message Numbers [*]_

.. [*] https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml#ssh-parameters-1

"""

from pcapkit.vendor.ssh.message_number import MessageNumber as SSH_MessageNumber

__all__ = ['SSH_MessageNumber']
