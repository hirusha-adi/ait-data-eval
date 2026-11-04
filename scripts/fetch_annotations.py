#!/usr/bin/env python3
"""Download exactly the artifacts in the reviewed annotation source manifest."""

import argparse
import hashlib
import json
from pathlib import Path
import tempfile
from urllib.request import urlopen


def fetch(data_root):
    root = data_root.resolve() / "annotations"
    manifest = json.loads((root / "sources.json").read_text(encoding="utf-8"))
    for artifact in manifest["artifacts"]:
        relative = Path(artifact["path"]).relative_to("data/annotations")
        destination = root / relative
        if not destination.resolve().is_relative_to(root):
            raise ValueError(f"Artifact path escapes annotation directory: {relative}")
        if destination.exists():
            actual = hashlib.sha256(destination.read_bytes()).hexdigest()
            if actual != artifact["sha256"]:
                raise ValueError(f"Existing artifact checksum mismatch; left unchanged: {destination}")
            print(f"Verified {relative}", flush=True)
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        with urlopen(artifact["url"], timeout=60) as response:
            content = response.read()
        if len(content) != artifact["bytes"] or hashlib.sha256(content).hexdigest() != artifact["sha256"]:
            raise ValueError(f"Downloaded artifact does not match pinned checksum: {relative}")
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temporary:
            temporary.write(content)
            temporary_path = Path(temporary.name)
        temporary_path.rename(destination)
        print(f"Downloaded and verified {relative}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=Path("data"))
    fetch(parser.parse_args().data_root)
