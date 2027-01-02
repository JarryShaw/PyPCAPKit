# -*- coding: utf-8 -*-
"""BGP Finite State Machine Error Subcodes
=============================================

.. module:: pcapkit.vendor.bgp.fsm_error

This module contains the vendor crawler for **BGP Finite State Machine Error Subcodes**,
which is automatically generating :class:`pcapkit.const.bgp.fsm_error.FSMError`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['FSMError']


class FSMError(Vendor):
    """BGP Finite State Machine Error Subcodes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/bgp-finite-state-machine-error-subcodes.csv'


if __name__ == '__main__':
    FSMError()
