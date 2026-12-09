# netprobe

Concurrent TCP port scanner with optional banner grabbing. Pure Python stdlib.

```bash
netprobe 127.0.0.1 22,80,443,8000-8010
netprobe example.com 21,22,80,443 --banner
netprobe 127.0.0.1 1-1024 --workers 64 --json
netprobe 127.0.0.1 22,80 --all-states      # include closed/filtered
```

Output (open only by default): `host:port open  <banner>`. Exit code 0 when at
least one port is open, 1 when none, 2 on usage errors.

```python
import netprobe

netprobe.parse_ports("22,80,8000-8002")              # [22, 80, 8000, 8001, 8002]
results = netprobe.scan("127.0.0.1", [22, 80], timeout=0.5, banner=True)
results[0].state, results[0].banner                  # "open", "SSH-2.0-..."
```

States are `open` / `closed` (connection refused) / `filtered` (timeout).

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see `LICENSE`.
