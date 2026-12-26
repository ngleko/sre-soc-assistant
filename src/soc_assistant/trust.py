"""TLS trust for the Wazuh services: an authority the operator names, nothing else."""

from __future__ import annotations

import ssl
from pathlib import Path


def pinned_context(cafile: Path | str) -> ssl.SSLContext:
    """A client context that trusts only ``cafile``, checking chain, dates and the server's name.

    Python 3.13 turned on X.509 strict mode by default, which also refuses an authority with no
    key-usage extension: the root CA that Wazuh's own certificate tool makes has none, so every
    Wazuh deployment built the documented way would be refused. Only that conformance mode is
    turned off; whom we trust, and the checks that matter, stay as they are.
    """
    context = ssl.create_default_context(cafile=str(cafile))
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context
