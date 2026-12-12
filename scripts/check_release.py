import json
import os
import tomllib
from pathlib import Path

root=Path(__file__).resolve().parents[1]
version=tomllib.loads((root/"pyproject.toml").read_text())["project"]["version"]
assert os.environ["RELEASE_TAG"] == "v"+version, "Release tag must exactly match the package version"
status=json.loads((root/"release-readiness.json").read_text())
assert status["version"] == version, "Readiness must match the package version"
assert status["ready"], "Publishing is blocked until the acceptance checklist and test matrix are complete"
