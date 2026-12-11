# CrossCtlFrameworks — © Strategic Business Systems. All rights reserved.
"""Write the secrets docker-compose.yml requires into .env, if they are missing.

docker-compose.yml carries no default secrets (the repository is public, so a
default is a published credential). This gives each checkout its own random
values. It appends only what is missing and never rewrites a value already set:
replacing CCF_AI_CREDENTIAL_MASTER_KEY in place would make every stored
credential unreadable, and replacing CCF_DB_PASSWORD would not change the
password of an already-initialized database volume.

Values are never printed. Run with `make secrets`.
"""

from __future__ import annotations

import os
import re
import secrets
import sys
from pathlib import Path

REQUIRED = ("CCF_AUTH_SESSION_SECRET", "CCF_AI_CREDENTIAL_MASTER_KEY", "CCF_DB_PASSWORD")


def main(path: Path) -> int:
    text = path.read_text() if path.exists() else ""
    present = set(re.findall(r"^\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*\S", text, re.M))
    missing = [name for name in REQUIRED if name not in present]

    if missing:
        lines = [f"{name}={secrets.token_urlsafe(32)}" for name in missing]
        prefix = "" if not text or text.endswith("\n") else "\n"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as fh:
            fh.write(prefix + "\n".join(lines) + "\n")
    os.chmod(path, 0o600)

    for name in REQUIRED:
        print(f"{name}: {'generated' if name in missing else 'already set, kept'}")
    if "CCF_DB_PASSWORD" in missing:
        print(
            "If a ccf_pgdata volume already exists, its password is unchanged: "
            "set it with ALTER USER ccf PASSWORD inside the db, or the stack "
            "cannot connect."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else ".env")))
