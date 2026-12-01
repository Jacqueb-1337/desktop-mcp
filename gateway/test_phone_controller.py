import unittest
from ipaddress import IPv4Address
from phone_controller import authorize, filter_projects, valid_vpn_pair

A = "a" * 32
B = "b" * 32
def request(name, args):
    return {"jsonrpc":"2.0", "id":"test", "method":"tools/call", "params":{"name":name,"arguments":args}}

class PhoneControllerTests(unittest.TestCase):
    def test_private_tailscale_address_pair(self):
        self.assertTrue(valid_vpn_pair(IPv4Address("100.64.10.1"), IPv4Address("100.100.10.2")))
        self.assertTrue(valid_vpn_pair(IPv4Address("10.93.42.1"), IPv4Address("10.93.42.2")))
        for invalid in ("127.0.0.1", "8.8.8.8", "169.254.0.1", "100.64.10.1", "192.168.1.2"):
            self.assertFalse(valid_vpn_pair(IPv4Address("100.64.10.1"), IPv4Address(invalid)))
    def test_reuses_gateway_command_shape(self):
        name, req = authorize(request("terminal_run", {"host_id":A,"workspace_id":"default","command":"pwd","terminal_id":"example","context":"user"}), {A})
        self.assertEqual(name,"terminal_run")
        self.assertEqual(req["params"]["arguments"]["command"],"pwd")
        self.assertEqual(req["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],"2026-07-28")
    def test_rejects_other_host(self):
        with self.assertRaises(PermissionError):
            authorize(request("admin_command", {"host_id":B,"workspace_id":"default","command":"whoami"}), {A})
    def test_rejects_pairing(self):
        with self.assertRaises(PermissionError):
            authorize(request("pair_device", {"code":"example"}), {A})
    def test_rejects_invalid_workspace(self):
        with self.assertRaises(PermissionError):
            authorize(request("terminal_list", {"host_id":A,"workspace_id":"other"}), {A})
    def test_filters_both_result_representations(self):
        raw={"result":{"structuredContent":{"projects":[{"host_id":A},{"host_id":B}]},"content":[{"text":B}]}}
        result=filter_projects(raw,{A})
        self.assertEqual(result["result"]["structuredContent"]["projects"],[{"host_id":A}])
        self.assertNotIn(B,str(result))
    def test_unexpected_project_shape_fails_closed(self):
        with self.assertRaises(ValueError):
            filter_projects({"result":{"content":[{"text":B}]}},{A})

if __name__ == "__main__":
    unittest.main()
