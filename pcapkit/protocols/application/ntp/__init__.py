# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""NTP - Network Time Protocol
=================================

.. module:: pcapkit.protocols.application.ntp

:mod:`pcapkit.protocols.application.ntp` holds the abstract base of the NTP family,
:class:`~pcapkit.protocols.application.ntp.protocol.NTP`, in
:mod:`~pcapkit.protocols.application.ntp.protocol`, and the constants its members
share in :mod:`~pcapkit.protocols.application.ntp.const`.

.. versionadded:: 1.11.0

"""
from pcapkit.protocols.application.ntp.protocol import NTP

__all__ = ['NTP']
