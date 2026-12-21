"""Package only reviewed Git content. Never copy live working-directory data."""

import hashlib
import json
import re
from pathlib import Path
from subprocess import check_output
from zipfile import ZIP_DEFLATED, ZipFile


def git(*args):
    return check_output(["git", *args])


def package():
    root = Path("dist")
    root.mkdir(exist_ok=True)
    names = git("ls-files", "-z").decode().strip("\0").split("\0")
    allowed = re.compile(
        r"(?:\.github/workflows/validate.yml|\.github/FUNDING\.yml|\.env.example|\.gitattributes|\.gitignore|LICENSE|README.md|SECURITY.md|compose.yaml|repository.yaml|hacs.json|tests/ha_smoke.py|tools/release.py|docs/(?:command|mobile|globe|midnight|overview)\.png|custom_components/ha_sentinel/(?:__init__.py|sensor.py|binary_sensor.py|config_flow.py|bans.py|manifest.json|strings.json|translations/en.json|www/(?:cards.js|world.svg)|brand/icon(?:@2x)?.png)|sentinel/(?:\.dockerignore|(?:CHANGELOG|DOCS|README)\.md|Dockerfile|config.yaml|translations/en.yaml|icon.png|index.html|package(?:-lock)?.json|(?:network|reports|response|collector|archive-worker|activity|monitor|feeds|centre|bans|demo|geo|home|anonymity|intel|iptools|limits|operations|playwright.config|security|server|shared|store|vault)\.mjs|public/(?:shield.svg|NOTICES.txt)|src/(?:Dossier.jsx|dossier.css|Campaigns.jsx|campaigns.css|Response.jsx|response.css|Revision.jsx|revision.css|revision.mjs|Workbench.jsx|workbench.css|Help.jsx|help.css|Evidence.jsx|evidence.css|Threats.jsx|Centre.jsx|Studio.jsx|studio.css|Explorer.jsx|Command.jsx|Workspace.jsx|insights.mjs|command.css|BanReview.jsx|Clusters.jsx|clusters.mjs|Customize.jsx|Intelligence.jsx|IPTools.jsx|Investigate.jsx|Map.jsx|Replay.jsx|main.jsx|style.css|themes.css|ui.jsx)|tests/(?:dossier.test|dossier.spec|campaigns.test|response.test|revision.test|activity.test|monitor.test|feeds.test|anonymity.test|centre.test|studio.spec|brand|gallery|dashboard.spec|features.spec|intelligence.test|iptools.test|release.test|system.test)\.mjs))"
    )
    files = {}
    for name in names:
        if not allowed.fullmatch(name):
            raise ValueError("Unreviewed file " + name)
        data = git("show", ":" + name)
        if name.endswith(".png"):
            if any(chunk in data for chunk in (b"eXIf", b"tEXt", b"iTXt", b"zTXt")):
                raise ValueError("Check image metadata " + name)
        elif re.search(
            rb"(?i)(?:[a-z]:[/\\]Users[/\\]|/home/[^/]+/Documents|github_pat_[a-z0-9_]{20}|gh[pousr]_[0-9a-z]{30}|-----BEGIN [A-Z ]*PRIVATE KEY|eyJ[\w-]{16,}\.[\w-]{12,}\.)",
            data,
        ):
            raise ValueError("Check sensitive content " + name)
        if name == ".env.example":
            for line in data.splitlines():
                key, sep, value = line.partition(b"=")
                if sep and not key.startswith(b"#") and key not in (b"DEMO", b"COOKIE_SECURE", b"GEOLITE_AUTO_UPDATE") and value.strip():
                    raise ValueError("Example credentials and site details must be blank")
        files[name] = data
    version = json.loads(files["sentinel/package.json"])["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("Invalid release version")
    if (f'version: "{version}"'.encode() not in files["sentinel/config.yaml"]
            or json.loads(files["custom_components/ha_sentinel/manifest.json"])["version"] != version
            or json.loads(files["sentinel/package-lock.json"])["version"] != version):
        raise ValueError("Release versions do not match")
    hashes = []
    for kind, prefix, target in (
        ("Source", "", "ha-sentinel/"),
        ("Add-on", "sentinel/", "ha_sentinel/"),
        ("Companion", "custom_components/", "custom_components/"),
    ):
        path = root / f"HA-Sentinel-{version}-{kind}.zip"
        with ZipFile(path, "w", compression=ZIP_DEFLATED) as out:
            if kind == "Add-on":
                out.writestr("ha_sentinel/LICENSE", files["LICENSE"])
            if kind == "Companion":
                out.writestr("custom_components/ha_sentinel/LICENSE", files["LICENSE"])
            for name, data in files.items():
                if not name.startswith(prefix) or (
                    kind == "Add-on"
                    and name.startswith(("sentinel/tests/", "sentinel/playwright"))
                ):
                    continue
                out.writestr(target + name[len(prefix) :], data)
        with ZipFile(path) as archive:
            assert archive.testzip() is None
            print(kind, len(archive.namelist()))
        hashes.append(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name)
    (root / "SHA256SUMS.txt").write_text("\n".join(hashes) + "\n", encoding="utf8")


if __name__ == "__main__":
    package()
