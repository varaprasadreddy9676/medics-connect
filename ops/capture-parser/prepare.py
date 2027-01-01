"""Stage immutable synthetic V2 capture parser inventory without rotating V1 assets."""
import hashlib
from pathlib import Path
import re
import secrets
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import DEV, write, write_env, write_json


def main(archive, manifest):
    if re.fullmatch(r"[0-9a-f]{64}", manifest) is None:
        raise SystemExit("The capture parser builder did not return an approved manifest digest.")

    destination = DEV / "capture-parser"
    if destination.exists() or destination.is_symlink():
        raise SystemExit("A distinct V2 capture parser inventory already exists.")
    with archive.open("rb") as source:
        archive_digest = hashlib.file_digest(source, "sha256").hexdigest()

    with tempfile.TemporaryDirectory(prefix="capture-config-", dir=DEV) as scratch:
        stage = Path(scratch) / "ready"
        input_path = stage / "input"
        input_path.mkdir(mode=0o700, parents=True)
        source = DEV / "plugin/input"
        for name in ("publisher-ca.pem", "publisher-policy.json"):
            shutil.copyfile(source / name, input_path / name)
        shutil.copyfile(archive, input_path / "reference.dcplugin")
        write(input_path / "nonce", secrets.token_bytes(32))
        package = dict(pluginId="dc.parser.sim-capture", packageVersion="2.0.0",
                       manifestSha256=manifest, packageSha256=archive_digest)
        write_json(stage / "approval.json", dict(**package, mappingVersion="2.0.0"))
        write_json(input_path / "deployments.json",
                   [dict(**package, socketPath="/ipc/runtime/parser.sock", nonceFile="/ipc/runtime/nonce")])
        write_env(stage / "manifest.env", dict(DC_CAPTURE_PARSER_VERSION="2.0.0",
                                             DC_CAPTURE_PARSER_MANIFEST_SHA256=manifest,
                                             DC_CAPTURE_PARSER_PACKAGE_SHA256=archive_digest))
        stage.rename(destination)
    print("Signed V2 capture parser archive and approval metadata are ready.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
