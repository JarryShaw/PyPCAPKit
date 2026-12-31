# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.ospf.protocol.OSPF` Constant Enumerations
======================================================================================

.. module:: pcapkit.const.ospf

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.ospf.protocol.OSPF` implementations. Available
enumerations include:

.. list-table::

   * - :class:`OSPF_Authentication <pcapkit.const.ospf.authentication.Authentication>`
     - Authentication Codes [*]_
   * - :class:`OSPF_InstanceID <pcapkit.const.ospf.instance_id.InstanceID>`
     - OSPFv2 Instance IDs [*]_
   * - :class:`OSPF_Packet <pcapkit.const.ospf.packet.Packet>`
     - OSPF Packet Types [*]_
   * - :class:`OSPF_V3InstanceID <pcapkit.const.ospf.v3_instance_id.V3InstanceID>`
     - OSPFv3 Instance ID Address Family Values [*]_

.. [*] https://www.iana.org/assignments/ospf-authentication-codes/ospf-authentication-codes.xhtml#authentication-codes
.. [*] https://www.iana.org/assignments/ospfv2-parameters/ospfv2-parameters.xhtml#instance-ids
.. [*] https://www.iana.org/assignments/ospfv2-parameters/ospfv2-parameters.xhtml#ospfv2-parameters-3
.. [*] https://www.iana.org/assignments/ospfv3-parameters/ospfv3-parameters.xhtml#ospfv3-parameters-9

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.ospf.authentication import Authentication as OSPF_Authentication
    from pcapkit.const.ospf.instance_id import InstanceID as OSPF_InstanceID
    from pcapkit.const.ospf.packet import Packet as OSPF_Packet
    from pcapkit.const.ospf.v3_instance_id import V3InstanceID as OSPF_V3InstanceID

__all__ = ['OSPF_Authentication', 'OSPF_InstanceID', 'OSPF_Packet', 'OSPF_V3InstanceID']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'OSPF_Authentication': ('authentication', 'Authentication'),
    'OSPF_InstanceID': ('instance_id', 'InstanceID'),
    'OSPF_Packet': ('packet', 'Packet'),
    'OSPF_V3InstanceID': ('v3_instance_id', 'V3InstanceID'),
})
