"""Offline tests for PTESG v1.4 security.scan_calldata (static ABI decoding; nothing is sent or simulated)."""
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import guard  # noqa: E402
import security  # noqa: E402

PERMIT2 = "000000000022d473030f116ddee9f6b43ac78ba3"
EVIL = "ab" * 20
MAX = "f" * 64


def addr(a):
    return "0" * 24 + a


def uint(n):
    return "%064x" % n


def call(sel, *words):
    return "0x" + sel + "".join(words)


def codes(r):
    return {f.code for f in r.findings}


class TestCalldata(unittest.TestCase):
    def test_unlimited_approve_blocks(self):
        r = security.scan_calldata(call("095ea7b3", addr(EVIL), MAX))
        self.assertEqual(r.verdict, "BLOCK")
        self.assertIn("CALLDATA_UNLIMITED_APPROVAL", codes(r))
        self.assertEqual(r.details["function"], "approve(address,uint256)")
        self.assertEqual(r.details["spender"], "0x" + EVIL)
        self.assertTrue(r.details["unlimited"])

    def test_threshold_and_allowlist(self):
        r = security.scan_calldata(call("095ea7b3", addr(EVIL), uint(2 ** 255)))
        self.assertEqual(r.verdict, "BLOCK")
        r = security.scan_calldata(call("095ea7b3", addr(EVIL), uint(10 ** 18)))
        self.assertEqual((r.verdict, codes(r)), ("WARN", {"CALLDATA_SPENDER_NOT_ALLOWLISTED"}))
        r = security.scan_calldata(call("095ea7b3", addr(PERMIT2), MAX))
        self.assertEqual((r.verdict, codes(r)), ("WARN", {"CALLDATA_UNLIMITED_APPROVAL_ALLOWLISTED"}))
        r = security.scan_calldata(call("095ea7b3", addr(PERMIT2), uint(5)))
        self.assertEqual(r.verdict, "PASS")
        r = security.scan_calldata(call("095ea7b3", addr(EVIL), MAX), spender_allowlist={"0x" + EVIL})
        self.assertEqual(r.verdict, "WARN")

    def test_revoke_and_increase_allowance(self):
        r = security.scan_calldata(call("095ea7b3", addr(EVIL), uint(0)))
        self.assertEqual((r.verdict, codes(r)), ("PASS", {"CALLDATA_REVOKE"}))
        r = security.scan_calldata(call("39509351", addr(EVIL), MAX))
        self.assertEqual(r.verdict, "BLOCK")

    def test_set_approval_for_all(self):
        r = security.scan_calldata(call("a22cb465", addr(EVIL), uint(1)))
        self.assertEqual(r.verdict, "BLOCK")
        self.assertIn("CALLDATA_APPROVAL_FOR_ALL", codes(r))
        r = security.scan_calldata(call("a22cb465", addr(EVIL), uint(0)))
        self.assertEqual(r.verdict, "PASS")

    def test_transfer_variants(self):
        self.assertEqual(security.scan_calldata(call("a9059cbb", addr(EVIL), uint(1))).verdict, "PASS")
        self.assertEqual(security.scan_calldata(call("a9059cbb", addr("0" * 40), uint(1))).verdict, "BLOCK")
        r = security.scan_calldata(call("23b872dd", addr(EVIL), addr("cd" * 20), uint(1)))
        self.assertEqual((r.verdict, codes(r)), ("WARN", {"CALLDATA_TRANSFER_FROM"}))

    def test_permit_and_permit2(self):
        words = [addr("11" * 20), addr(EVIL), MAX, MAX, uint(27), "22" * 32, "33" * 32]
        r = security.scan_calldata(call("d505accf", *words))
        self.assertEqual(r.verdict, "BLOCK")
        self.assertTrue({"CALLDATA_UNLIMITED_APPROVAL", "CALLDATA_PERMIT_NO_DEADLINE"} <= codes(r))
        r = security.scan_calldata(call("87517c45", addr("44" * 20), addr(EVIL), uint(2 ** 160 - 1), uint(10 ** 10)))
        self.assertEqual(r.verdict, "BLOCK")

    def test_permit2_approve_near_max_uint160_is_unlimited(self):
        # Regression (Bugbot, Medium): UINT160_MAX - 1 (and anything >= 2**159) must count as unlimited.
        self.assertEqual(security.PERMIT2_UNLIMITED_THRESHOLD, 2 ** 159)
        for amount in (2 ** 160 - 1, 2 ** 160 - 2, 2 ** 159):
            r = security.scan_calldata(call("87517c45", addr("44" * 20), addr(EVIL), uint(amount), uint(10 ** 10)))
            self.assertEqual(r.verdict, "BLOCK", amount)
            self.assertIn("CALLDATA_UNLIMITED_APPROVAL", codes(r))
            self.assertTrue(r.details["unlimited"])
            r = security.scan_calldata(call("87517c45", addr("44" * 20), addr(PERMIT2), uint(amount), uint(10 ** 10)))
            self.assertEqual(r.verdict, "WARN", amount)  # allowlisted spender -> warn, never silently pass
            self.assertIn("CALLDATA_UNLIMITED_APPROVAL_ALLOWLISTED", codes(r))
        r = security.scan_calldata(call("87517c45", addr("44" * 20), addr(PERMIT2), uint(2 ** 159 - 1), uint(10 ** 10)))
        self.assertFalse(r.details["unlimited"])
        self.assertEqual(r.verdict, "PASS")
        r = security.scan_calldata(call("87517c45", addr("44" * 20), addr(EVIL), uint(2 ** 159 - 1), uint(10 ** 10)))
        self.assertEqual(r.verdict, "WARN")
        self.assertNotIn("CALLDATA_UNLIMITED_APPROVAL", codes(r))

    def test_malformed_inputs(self):
        for bad in ("0xzz", "0x123", "0x095ea7", call("095ea7b3", addr(EVIL)), "0x" + "00" * 9000):
            self.assertEqual(security.scan_calldata(bad).verdict, "BLOCK", bad[:20])
        r = security.scan_calldata(call("095ea7b3", "ff" * 12 + EVIL, uint(1)))
        self.assertIn("CALLDATA_DIRTY_ADDRESS", codes(r))
        self.assertEqual(security.scan_calldata("0x").verdict, "PASS")
        self.assertEqual(security.scan_calldata(call("095ea7b3", addr(EVIL), uint(1)), to="nope").verdict, "BLOCK")

    def test_unknown_and_multicall(self):
        self.assertIn("CALLDATA_UNKNOWN_SELECTOR", codes(security.scan_calldata("0xdeadbeef")))
        self.assertIn("CALLDATA_MULTICALL", codes(security.scan_calldata(call("ac9650d8", uint(32), uint(0)))))

    def test_cli(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = guard.main(["scan-calldata", call("095ea7b3", addr(EVIL), MAX), "--json"])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out.getvalue())["verdict"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
