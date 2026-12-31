# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""UDP FRAG Reassembly
=========================

.. module:: pcapkit.foundation.reassembly.udp

:mod:`pcapkit.foundation.reassembly.udp` holds the UDP FRAG reassembly class,
:class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP`, in
:mod:`~pcapkit.foundation.reassembly.udp.reassembly`, and its data models in
:mod:`~pcapkit.foundation.reassembly.udp.data`.

Its data classes are importable as ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.foundation.reassembly.udp.reassembly import UDP

# Data Models
from pcapkit.foundation.reassembly.udp.data import Buffer as Data_Buffer
from pcapkit.foundation.reassembly.udp.data import Datagram as Data_Datagram
from pcapkit.foundation.reassembly.udp.data import DatagramID as Data_DatagramID
from pcapkit.foundation.reassembly.udp.data import Packet as Data_Packet

__all__ = ['UDP']
