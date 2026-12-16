# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.ppp.protocol.PPP` Vendor Crawlers
=======================================================================

.. module:: pcapkit.vendor.ppp

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.link.ppp.protocol.PPP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`PPP_Protocol <pcapkit.vendor.ppp.protocol.Protocol>`
     - PPP DLL Protocol Numbers [*]_
   * - :class:`PPP_Code <pcapkit.vendor.ppp.code.Code>`
     - PPP LCP and IPCP Codes [*]_
   * - :class:`PPP_ECPOption <pcapkit.vendor.ppp.ecp_option.ECPOption>`
     - PPP ECP Configuration Option Types [*]_
   * - :class:`PPP_CCPOption <pcapkit.vendor.ppp.ccp_option.CCPOption>`
     - PPP CCP Configuration Option Types [*]_
   * - :class:`PPP_ATCPOption <pcapkit.vendor.ppp.atcp_option.ATCPOption>`
     - PPP ATCP Configuration Option Types [*]_
   * - :class:`PPP_OSINLCPOption <pcapkit.vendor.ppp.osinlcp_option.OSINLCPOption>`
     - PPP OSINLCP Configuration Option Types [*]_
   * - :class:`PPP_IPXCPOption <pcapkit.vendor.ppp.ipxcp_option.IPXCPOption>`
     - PPP (IPXCP) Configuration Options [*]_
   * - :class:`PPP_BACPOption <pcapkit.vendor.ppp.bacp_option.BACPOption>`
     - PPP BACP Configuration Option Types [*]_
   * - :class:`PPP_BAPType <pcapkit.vendor.ppp.bap_type.BAPType>`
     - PPP BAP Datagram Types [*]_
   * - :class:`PPP_BAPResponseCode <pcapkit.vendor.ppp.bap_response_code.BAPResponseCode>`
     - PPP BAP Response Codes [*]_
   * - :class:`PPP_BAPOption <pcapkit.vendor.ppp.bap_option.BAPOption>`
     - PPP BAP Datagram Option Types [*]_

.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-2
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-3
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-6
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-7
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-13
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-14
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-19
.. [*] https://www.rfc-editor.org/rfc/rfc2125#section-4
.. [*] https://www.rfc-editor.org/rfc/rfc2125#section-5.5
.. [*] https://www.rfc-editor.org/rfc/rfc2125#section-5.5
.. [*] https://www.rfc-editor.org/rfc/rfc2125#section-6

"""

from pcapkit.vendor.ppp.atcp_option import ATCPOption as PPP_ATCPOption
from pcapkit.vendor.ppp.bacp_option import BACPOption as PPP_BACPOption
from pcapkit.vendor.ppp.bap_option import BAPOption as PPP_BAPOption
from pcapkit.vendor.ppp.bap_response_code import BAPResponseCode as PPP_BAPResponseCode
from pcapkit.vendor.ppp.bap_type import BAPType as PPP_BAPType
from pcapkit.vendor.ppp.ccp_option import CCPOption as PPP_CCPOption
from pcapkit.vendor.ppp.code import Code as PPP_Code
from pcapkit.vendor.ppp.ecp_option import ECPOption as PPP_ECPOption
from pcapkit.vendor.ppp.ipxcp_option import IPXCPOption as PPP_IPXCPOption
from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption as PPP_OSINLCPOption
from pcapkit.vendor.ppp.protocol import Protocol as PPP_Protocol

__all__ = ['PPP_Protocol', 'PPP_Code', 'PPP_ECPOption', 'PPP_CCPOption', 'PPP_ATCPOption',
           'PPP_OSINLCPOption', 'PPP_IPXCPOption', 'PPP_BACPOption', 'PPP_BAPType',
           'PPP_BAPResponseCode', 'PPP_BAPOption']
