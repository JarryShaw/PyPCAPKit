# -*- coding: utf-8 -*-
"""OSPFv2 Instance IDs
=========================

.. module:: pcapkit.vendor.ospf.instance_id

This module contains the vendor crawler for **OSPFv2 Instance IDs**,
which is automatically generating :class:`pcapkit.const.ospf.instance_id.InstanceID`.

The registry is the one :rfc:`6549#section-8` creates, for the Instance ID of the
OSPFv2 header (:rfc:`6549#section-2`). Its ranges are ``Private Use`` and
``Unassigned``, notation rather than names anyone assigned, so each resolves under
its bare label (:ref:`mint-criterion`). OSPFv3's Instance ID has a registry of its
own, the Address Family values of :rfc:`5838`, so this one is OSPFv2's alone.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['InstanceID']


class InstanceID(Vendor):
    """OSPFv2 Instance IDs"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ospfv2-parameters/instance-ids.csv'


if __name__ == '__main__':
    InstanceID()
