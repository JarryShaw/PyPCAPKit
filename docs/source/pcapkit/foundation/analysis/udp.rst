=====================
UDP Datagram Analysis
=====================

.. module:: pcapkit.foundation.analysis.udp

:mod:`pcapkit.foundation.analysis.udp` contains
:func:`~pcapkit.foundation.analysis.udp.udp_datagram` only, which parses the original
UDP datagram that :class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP` reassembled
from its FRAG fragments (:rfc:`9868#section-11.4`). The parse itself is
:meth:`UDP.analyze_datagram <pcapkit.protocols.transport.udp.protocol.UDP.analyze_datagram>`.

.. versionadded:: 1.13.0

.. autofunction:: pcapkit.foundation.analysis.udp.udp_datagram
