Options Read by Their Length
============================

.. module:: pcapkit.corekit.schema.declared_length

:mod:`pcapkit.corekit.schema.declared_length` carries an option that
:class:`~pcapkit.corekit.fields.collections.OptionField` read by a Length
disagreeing with its fields through to the option's data, so that a protocol
rebuilt from that data writes the octets the Length declared. The option lists of
TCP, IPv4, HOPOPT, IPv6-Opts, the Mobility Header, HIP, ICMPv6 Neighbor Discovery,
SCTP and PCAP-NG read their options so.

.. versionadded:: 1.10.0

.. autofunction:: pcapkit.corekit.schema.declared_length.declared_octets
.. autofunction:: pcapkit.corekit.schema.declared_length.keep_declared
.. autofunction:: pcapkit.corekit.schema.declared_length.replay_declared
