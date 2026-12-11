# -*- coding: utf-8 -*-
"""SSH Message Numbers
=========================

.. module:: pcapkit.vendor.ssh.message_number

This module contains the vendor crawler for **SSH Message Numbers**,
which is automatically generating
:class:`pcapkit.const.ssh.message_number.MessageNumber`.

The registry is IANA's ``Message Numbers`` table of the Secure Shell (SSH)
Protocol Parameters, which :rfc:`4250#section-4.1` established, in the
``Value, Message ID, Reference`` shape
:meth:`~pcapkit.vendor.default.Vendor.process` reads. A binary packet's payload
opens with the number, one octet (:rfc:`4253#section-6`), and the registry's
range rows cover every value of it, so the generated ``_missing_`` names each
unlisted number after the range holding it.

"""

import sys

from pcapkit.vendor.default import Vendor

__all__ = ['MessageNumber']


class MessageNumber(Vendor):
    """SSH Message Numbers"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ssh-parameters/ssh-parameters-1.csv'


if __name__ == '__main__':
    sys.exit(MessageNumber())  # type: ignore[arg-type]
