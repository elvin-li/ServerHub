"""L26: ``catalog._host_ports`` reads port ranges and the long compose syntax.

Before: only ``"host:container"`` short entries were read.  A range
(``"9000-9002:9000-9002"``) or a long-form entry (``published: 8443``) was
invisible, so an installed stack holding those ports did not claim them and a
second install picked the same port; ``compose up`` then failed on
"port is already allocated" and rolled the install back.
"""
from __future__ import annotations

import unittest

from hub import catalog

BODY = """services:
  a:
    image: x
    ports:
      - "127.0.0.1:3000:3000"
      - 8080:80
      - "9000-9002:9000-9002"
      - target: 80
        published: 8443
        protocol: tcp
      - target: 81
        published: "8444"
      - "53:53/udp"
      - "7000"
  b:
    image: y
    environment:
      published: 1234
"""


class HostPortFormsTests(unittest.TestCase):
    def test_ranges_and_long_syntax_are_claimed(self):
        self.assertEqual(
            catalog._host_ports(BODY),
            [3000, 8080, 9000, 9001, 9002, 8443, 8444, 53],
        )

    def test_a_huge_range_is_not_expanded(self):
        body = 'services:\n  a:\n    ports:\n      - "1-65535:1-65535"\n'
        self.assertEqual(catalog._host_ports(body), [])

    def test_long_syntax_host_range(self):
        body = ('services:\n  a:\n    ports:\n      - target: 80\n'
                '        published: "5000-5001"\n')
        self.assertEqual(catalog._host_ports(body), [5000, 5001])


if __name__ == "__main__":
    unittest.main()
