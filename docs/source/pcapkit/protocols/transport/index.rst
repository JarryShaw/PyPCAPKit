Transport Layer
===============

.. module:: pcapkit.protocols.transport

:mod:`pcapkit.protocols.transport` holds the transport layer protocols.

.. toctree::
   :maxdepth: 1

   transport
   dccp
   sctp
   t2
   tcp
   udp

.. todo::

   Implement QUIC; :doc:`/contributing/pep` gives its issue.

Protocol Registry
-----------------

.. data:: TRANSTYPE
   :module: pcapkit.protocols.transport

   alias of :class:`pcapkit.const.reg.transtype.TransType`
