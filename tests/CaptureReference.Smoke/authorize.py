"""Obtain short-lived credentials from the disposable realm and pass them over stdin."""
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops"))
from bootstrap import CONTEXT_SCOPES, DEV, HUMAN_SCOPES
from demo import authorize
from local_http import claims_for_bootstrap, service_token, wait_for_idp

site = json.loads((DEV / "capture/fixture.json").read_text())["site"]
metadata = wait_for_idp()
human = authorize(metadata, site, automated=True)
claims_for_bootstrap(human, "dc-operator", [*HUMAN_SCOPES, "capture:request"])
context, _ = service_token("dc-context-demo", DEV / "auth/context-client-secret", CONTEXT_SCOPES)
result = subprocess.run(sys.argv[1:], cwd=ROOT, text=True, timeout=125,
                        input=json.dumps({"human": human, "context": context}))
sys.exit(result.returncode)
