import socket
import threading
import unittest

import netprobe
from netprobe import parse_ports, scan, scan_port


class Listener:
    """One-shot TCP listener that optionally sends a banner then closes."""

    def __init__(self, banner=b""):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.banner = banner
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            while True:
                conn, _ = self.sock.accept()
                if self.banner:
                    conn.sendall(self.banner)
                conn.close()
        except OSError:
            pass

    def close(self):
        self.sock.close()


class TestNetprobe(unittest.TestCase):
    def setUp(self):
        self.listener = Listener(b"SSH-2.0-testbanner\r\n")

    def tearDown(self):
        self.listener.close()

    def closed_port(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        sock.close()
        return port

    def test_parse_ports(self):
        self.assertEqual(parse_ports("22,80"), [22, 80])
        self.assertEqual(parse_ports("8000-8002"), [8000, 8001, 8002])
        self.assertEqual(parse_ports("80,80,79-80"), [79, 80])
        for bad in ("", "abc", "0", "65536", "9000-8000", "80-"):
            with self.assertRaises(ValueError, msg=bad):
                parse_ports(bad)

    def test_open_and_closed(self):
        self.assertEqual(scan_port("127.0.0.1", self.listener.port).state, "open")
        # Windows loopback refusal can take ~2s to arrive; allow for it.
        self.assertEqual(scan_port("127.0.0.1", self.closed_port(), timeout=5).state, "closed")

    def test_banner_grab(self):
        result = scan_port("127.0.0.1", self.listener.port, banner=True, timeout=2)
        self.assertEqual(result.state, "open")
        self.assertIn("SSH-2.0-testbanner", result.banner)

    def test_scan_filters_and_sorts(self):
        closed = self.closed_port()
        results = scan("127.0.0.1", [closed, self.listener.port], timeout=0.5)
        self.assertEqual([r.port for r in results], [self.listener.port])
        all_results = scan("127.0.0.1", [self.listener.port, closed],
                           timeout=5, states=None)
        self.assertEqual([r.port for r in all_results], sorted([self.listener.port, closed]))

    def test_service_names(self):
        self.assertEqual(netprobe.service_name(22), "ssh")
        self.assertEqual(netprobe.service_name(443), "https")
        self.assertEqual(netprobe.service_name(59999), "")
        result = scan_port("127.0.0.1", self.listener.port)
        self.assertEqual(result.service, "")
        self.assertIn("service", result.to_dict())

    def test_cli_open_then_closed(self):
        self.assertEqual(netprobe.main(["127.0.0.1", str(self.listener.port)]), 0)
        self.assertEqual(netprobe.main(
            ["127.0.0.1", str(self.closed_port()), "--timeout", "0.3"]), 1)
        self.assertEqual(netprobe.main(["127.0.0.1", "bogus"]), 2)


if __name__ == "__main__":
    unittest.main()
