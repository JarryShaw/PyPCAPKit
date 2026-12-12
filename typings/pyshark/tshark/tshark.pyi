"""``pyshark.tshark.tshark`` as of pyshark 0.6: locating the tshark binary, and reading its version."""

from packaging.version import Version

# raises ``TSharkNotFoundException`` when no candidate path exists
def get_process_path(tshark_path: str | None = None, process_name: str = 'tshark') -> str: ...

# the ``X.Y.Z`` on the first line ``tshark -v`` prints
def get_tshark_version(tshark_path: str | None = None) -> Version: ...
