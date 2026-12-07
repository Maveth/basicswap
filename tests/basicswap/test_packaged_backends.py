import os
import tempfile
import unittest
from unittest.mock import Mock, patch

from basicswap.bin import run


class WalletLauncherTest(unittest.TestCase):
    def test_source_and_packaged_daemon_options(self):
        client = Mock()
        client.getXMRTrustedDaemon.return_value = False
        client.getXMRWalletProxy.return_value = (None, None)
        opts = run.xmrWalletDaemonOptions(client, 6, {"rpchost": "mynode", "rpcport": 18081})
        for managed in ("", "1"):
            with self.subTest(managed=managed), tempfile.TemporaryDirectory() as folder:
                with patch.dict(os.environ, BSX_MANAGED_WALLET_BACKENDS=managed), patch.object(run.subprocess, "Popen") as launch:
                    run.startXmrWalletDaemon(folder, folder, "monero-wallet-rpc", opts)
                    call = launch.call_args
                    address = call.args[0][call.args[0].index("--daemon-address") + 1]
                    self.assertEqual(address, "http://127.0.0.1:28182" if managed else "mynode:18081")
                    for stream in ("stdout", "stderr"):
                        call.kwargs[stream].close()
