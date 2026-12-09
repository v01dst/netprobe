"""netprobe — concurrent TCP port scanner with optional banner grabbing."""

import argparse
import json
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

__version__ = "0.2.0"
__all__ = ["parse_ports", "scan_port", "scan", "PortResult", "main", "__version__"]

_PORT_ITEM_RE = re.compile(r"^\d+(-\d+)?$")


COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 6379: "redis", 8080: "http-alt",
    8443: "https-alt", 27017: "mongodb",
}


def service_name(port):
    return COMMON_SERVICES.get(int(port), "")


@dataclass
class PortResult:
    host: str
    port: int
    state: str            # open | closed | filtered
    banner: str = ""
    service: str = ""

    def to_dict(self):
        return {"host": self.host, "port": self.port,
                "state": self.state, "banner": self.banner, "service": self.service}


def parse_ports(spec):
    """Parse '22,80,8000-8010' into a sorted unique list of ports."""
    ports = set()
    for item in str(spec).split(","):
        item = item.strip()
        if not item:
            continue
        if not _PORT_ITEM_RE.match(item):
            raise ValueError(f"invalid port spec {item!r} (expected '80' or '8000-8010')")
        if "-" in item:
            lo_s, hi_s = item.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                raise ValueError(f"invalid port range {item!r}: start exceeds end")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(item))
    if not ports:
        raise ValueError("no ports given")
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"port(s) out of range 1-65535: {sorted(bad)}")
    return sorted(ports)


def _clean_banner(raw):
    text = raw.decode("utf-8", errors="replace")
    text = "".join(ch if ch.isprintable() else "�" for ch in text)
    return text.strip()[:200]


def scan_port(host, port, timeout=1.0, banner=False):
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except ConnectionRefusedError:
        return PortResult(host, port, "closed")
    except socket.timeout:
        return PortResult(host, port, "filtered")
    except OSError:
        return PortResult(host, port, "closed")
    text = ""
    try:
        if banner:
            sock.settimeout(min(timeout, 1.0))
            try:
                text = _clean_banner(sock.recv(256))
            except OSError:
                text = ""
    finally:
        sock.close()
    return PortResult(host, port, "open", text, service=service_name(port))


def scan(host, ports, timeout=1.0, workers=32, banner=False, states=("open",)):
    ports = list(ports)
    if len(ports) == 1:
        results = [scan_port(host, ports[0], timeout=timeout, banner=banner)]
    else:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports)))) as pool:
            results = list(pool.map(
                lambda p: scan_port(host, p, timeout=timeout, banner=banner), ports))
    results.sort(key=lambda r: r.port)
    if states:
        results = [r for r in results if r.state in states]
    return results


def main(argv=None):
    p = argparse.ArgumentParser(prog="netprobe", description=__doc__)
    p.add_argument("host")
    p.add_argument("ports", help="e.g. 22,80,443 or 8000-8010")
    p.add_argument("--timeout", type=float, default=1.0)
    p.add_argument("--workers", type=int, default=32)
    p.add_argument("--banner", action="store_true", help="grab a banner from open ports")
    p.add_argument("--all-states", action="store_true",
                   help="report closed/filtered ports too (default: open only)")
    p.add_argument("--json", action="store_true", help="JSON output")
    args = p.parse_args(argv)
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    results = scan(args.host, ports, timeout=args.timeout, workers=args.workers,
                   banner=args.banner, states=None if args.all_states else ("open",))
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in results:
            line = f"{r.host}:{r.port} {r.state}"
            if r.service:
                line += f" [{r.service}]"
            if r.banner:
                line += f"  {r.banner}"
            print(line)
        print(f"{len(results)} open port(s) of {len(ports)} scanned", file=sys.stderr)
    return 0 if any(r.state == "open" for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
