"""Target format tests that never resolve a name or contact a host."""

import unittest

from app.utils.validators import validate_target


class TargetValidationTests(unittest.TestCase):
    def test_accepted_targets_are_normalized(self) -> None:
        cases = {
            " 192.0.2.10 ": "192.0.2.10",
            "2001:0DB8:0:0::000A": "2001:db8::a",
            "::1": "::1",
            "Router-01": "router-01",
            "10-12.site.example": "10-12.site.example",
            "SERVER.Example.": "server.example.",
            "xn--bcher-kva.example": "xn--bcher-kva.example",
            ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61)):
                ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61)),
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(validate_target(raw), expected)

    def test_malformed_and_multi_target_inputs_are_rejected(self) -> None:
        for raw in (
            "", "   ", "999.1.2.3", "192.168.001.1", "127.1", "2130706433",
            "0x7f000001", "0x7f.0.0.1", "2001:db8:::", "fe80::1%eth0",
            "192.0.2.1/24", "192.0.2.1-8", "192.0.2-4.1-8", "192.0.2.*", "192.0.2.1,192.0.2.2",
            "one.example two.example", "https://host.example", "host.example:80",
            "-sV", "a-.example", "a_b.example", "a..example", ".", "bücher.example",
            "host.example;echo", "\x00host.example", "a" * 64 + ".example",
            ".".join(("a" * 63,) * 4),
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    validate_target(raw)
