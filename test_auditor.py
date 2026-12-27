import unittest
from auditor import scan_bytecode_selectors, decode_abi_uint, decode_abi_address


class TestAuditor(unittest.TestCase):
    def test_detects_mint_backdoor_and_upgrade(self):
        # Simulated bytecode containing PUSH4 mint(address,uint256) (6340c10f19) and upgradeTo (633659cfe6)
        fake_code = "0x60806040526340c10f19633659cfe66306fdde03"
        res = scan_bytecode_selectors(fake_code)
        selectors = [d["selector"] for d in res["dangerous_selectors"]]
        self.assertIn("0x40c10f19", selectors)
        self.assertIn("0x3659cfe6", selectors)
        self.assertIn("name()", res["standard_selectors"])

    def test_decoders(self):
        self.assertEqual(decode_abi_uint("0x0000000000000000000000000000000000000000000000000000000000000012"), 18)
        self.assertEqual(
            decode_abi_address("0x0000000000000000000000001234567890abcdef1234567890abcdef12345678"),
            "0x1234567890abcdef1234567890abcdef12345678",
        )


if __name__ == "__main__":
    unittest.main()
