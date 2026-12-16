TALIv1 - Transport Adapter Layer Interface Version 1.0
======================================================

.. module:: pcapkit.protocols.application.taliv1
.. module:: pcapkit.protocols.application.taliv1.protocol

:mod:`pcapkit.protocols.application.taliv1.protocol` contains
:class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1` only, which implements
an extractor for version 1.0 of the Transport Adapter Layer Interface (TALI)
[:rfc:`3094`]. Its layout, parsing and construction come from
:class:`~pcapkit.protocols.application.tali.protocol.TALI`; it checks a message
against the LENGTH values of Table 3 (:rfc:`3094#section-3.1`), which hold no
``mgmt``, ``xsrv`` or ``spcl`` OPCODE.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.taliv1.protocol.TALIv1
   :no-members:
   :show-inheritance:

   .. automethod:: id
