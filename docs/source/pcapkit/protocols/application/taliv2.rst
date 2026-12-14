TALIv2 - Transport Adapter Layer Interface Version 2.0
======================================================

.. module:: pcapkit.protocols.application.taliv2
.. module:: pcapkit.protocols.application.taliv2.protocol

:mod:`pcapkit.protocols.application.taliv2.protocol` contains
:class:`~pcapkit.protocols.application.taliv2.protocol.TALIv2` only, which implements
an extractor for version 2.0 of the Transport Adapter Layer Interface (TALI)
[:rfc:`3094`]. Its layout, parsing and construction come from
:class:`~pcapkit.protocols.application.tali.protocol.TALI`; it checks a message
against the LENGTH values of Table 11 (:rfc:`3094#section-4.5`), which add the
``mgmt``, ``xsrv`` and ``spcl`` OPCODEs and change those of ``sccp``, ``mtp3`` and
``saal``.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.taliv2.protocol.TALIv2
   :no-members:
   :show-inheritance:

   .. automethod:: id
