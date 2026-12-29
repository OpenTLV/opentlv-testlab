# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Test that support for one request never extends to another one.

The tests apply the support decision of the pinned Probe to its published
example, which decodes more widths than it encodes. They run only where the
pinned Probe package is installed, as in the fixed-e2e job, which sets
OPENTLV_TESTLAB_REQUIRE_PROBE so that they cannot be skipped there.
"""

import copy
import importlib.util
import json
import os
from importlib.resources import files
import unittest


PROBE = importlib.util.find_spec("opentlv_probe") is not None
REQUIRE_PROBE = os.environ.get("OPENTLV_TESTLAB_REQUIRE_PROBE") == "1"
FIXED = "urn:opentlv:corpus:standard:fixed"


def configuration(tag, length):
    return {name: {"width": width, "byte_order": "big-endian"} for name, width in (("tag", tag), ("length", length))}


@unittest.skipUnless(PROBE or REQUIRE_PROBE, "the pinned Probe package is not installed")
class RequestSupport(unittest.TestCase):
    def setUp(self):
        example = files("opentlv_probe") / "protocol/examples/asymmetric-widths.json"
        self.record = json.loads(example.read_bytes())

    def supported(self, record, operation, widths, strictness="strict"):
        """Return whether the declaration supports the configuration for exactly this request."""
        from opentlv_probe import Request
        from opentlv_probe.adapter import parse_handshake
        entry = parse_handshake(record).declaration.standard(FIXED, "flat", Request(operation, strictness, "sequence"))
        return entry is not None and entry.supports_configuration(configuration(*widths))

    def test_encoding_supports_fewer_widths_than_decoding(self):
        self.assertTrue(self.supported(self.record, "decode", (2, 2)))
        self.assertFalse(self.supported(self.record, "encode", (2, 2)))
        self.assertTrue(self.supported(self.record, "encode", (1, 1)))

    def test_undeclared_write_support_is_not_inherited(self):
        record = copy.deepcopy(self.record)
        record["standards"] = [entry for entry in record["standards"] if entry["request"]["operation"] == "decode"]
        self.assertTrue(self.supported(record, "decode", (1, 1)))
        for operation in ("encode", "decode-encode", "encode-decode"):
            self.assertFalse(self.supported(record, operation, (1, 1)), operation)

    def test_strict_support_does_not_cover_valid_input(self):
        self.assertFalse(self.supported(self.record, "decode", (1, 1), "valid-input"))

    def test_protocol_1_declarations_are_refused(self):
        from opentlv_probe.adapter import ProtocolViolation, parse_handshake
        numbered = copy.deepcopy(self.record)
        numbered["standards"][0]["ref"] = FIXED + ":1"
        listed = copy.deepcopy(self.record)
        entry = listed["standards"][0]
        entry["requests"] = [entry.pop("request")]
        for record in (numbered, listed, {**self.record, "version": 1}):
            with self.assertRaises(ProtocolViolation):
                parse_handshake(record)


if __name__ == "__main__":
    unittest.main()
