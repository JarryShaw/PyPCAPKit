# -*- coding: utf-8 -*-
"""OSPFv3 Instance ID Address Family Values
==============================================

.. module:: pcapkit.vendor.ospf.v3_instance_id

This module contains the vendor crawler for **OSPFv3 Instance ID Address Family Values**,
which is automatically generating :class:`pcapkit.const.ospf.v3_instance_id.V3InstanceID`.

The registry is the one :rfc:`5838#section-5` creates and :rfc:`6969` updates, for
the Instance ID of the OSPFv3 header (:rfc:`5340#appendix-A.3.1`). Its ranges resolve
under their bare labels (:ref:`mint-criterion`): ``Unassigned`` and ``Reserved for
Private Use`` are notation, and each address family's block of instances *dependent
on local policy* names the family and how an operator picks a code in it, not a name
anyone assigned to that code. OSPFv2's Instance ID has a registry of its own,
:rfc:`6549#section-8`'s, in :mod:`pcapkit.vendor.ospf.instance_id`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['V3InstanceID']


class V3InstanceID(Vendor):
    """OSPFv3 Instance ID Address Family Values"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ospfv3-parameters/ospfv3-parameters-9.csv'


if __name__ == '__main__':
    V3InstanceID()
