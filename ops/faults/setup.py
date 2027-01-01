"""Create an explicitly selected, task-local fault overlay for the synthetic reference only."""
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import DEV, leaf, write, write_json


def main():
    os.umask(0o077)
    destination = DEV / "faults"
    if not (DEV / ".bootstrap-complete").is_file() or destination.exists():
        raise SystemExit("Prepare the reference environment and use a new synthetic fault fixture.")
    with tempfile.TemporaryDirectory(prefix="fault-fixture-", dir=DEV) as scratch:
        ready = Path(scratch) / "prepared"
        tls = ready / "tls"
        tls.mkdir(parents=True)
        (ready / "state").mkdir()
        issuer = DEV / "pki/tls-ca"
        private, cert = leaf(Path(scratch) / "gate", "synthetic receipt test gate",
                             (issuer.with_suffix(".key"), issuer.with_suffix(".pem")),
                             "serverAuth", ["receipt-gate"])
        write(tls / "server.key", private.read_bytes())
        write(tls / "server.pem", cert.read_bytes())
        write(tls / "ca.pem", issuer.with_suffix(".pem").read_bytes())
        config = json.loads((DEV / "consumer/configuration/consumer.json").read_text())
        config.update(cloudOrigin="https://receipt-gate:8445/", cloudApprovedIp="172.29.231.4")
        write_json(ready / "consumer.json", config)
        ready.rename(destination)
    print("Synthetic HTTPS receipt fault overlay configured with a closed release gate.")


if __name__ == "__main__":
    main()
