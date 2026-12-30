"""Keep unrelated CLI tests independent of the machine's active installation."""
from unittest.mock import patch

import onevpn


def isolated_preflight(stack, root):
    for owner, field, child in ((onevpn, "BIN", "bin"),
                                (onevpn.fw, "TRIAL", "firewall-trial.json"),
                                (onevpn.deployment, "GUARD", "onevpn-recover.service")):
        stack.enter_context(patch.object(owner, field, root / child))
    # The interactive offer reads live SSH sockets and kernel rules. Its own
    # tests supply explicit fixtures and use real network stacks only in QEMU.
    stack.enter_context(patch.object(onevpn.fw, "offer", return_value=None))
