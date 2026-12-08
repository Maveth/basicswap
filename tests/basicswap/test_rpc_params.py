import json
import unittest
from unittest.mock import Mock

from basicswap.rpc import Jsonrpc


class TestRpcParams(unittest.TestCase):
    def test_params_on_wire(self):
        transport = Mock()
        transport._extra_headers = []
        client = Jsonrpc("http://localhost/", transport=transport)
        for params, expected in (
            (None, []),
            ([], []),
            ({}, {}),
            ([0, None], [0, None]),
            ({"height": 0}, {"height": 0}),
        ):
            with self.subTest(params=params):
                client.json_request("example", params)
                body = json.loads(transport.send_content.call_args.args[1])
                self.assertEqual(body["params"], expected)
