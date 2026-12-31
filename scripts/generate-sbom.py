#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 JSON SBOM for shipped Linux runtime dependencies."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]


def workspace_version() -> str:
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    return cargo["workspace"]["package"]["version"]


def linux_target() -> str:
    if shutil.which("rustc"):
        out = subprocess.run(
            ["rustc", "-vV"], check=True, capture_output=True, text=True
        ).stdout
        for line in out.splitlines():
            if line.startswith("host:"):
                host = line.split(":", 1)[1].strip()
                if "linux" in host:
                    return host
    return "x86_64-unknown-linux-gnu"


def shipped_cargo_keys() -> set[tuple[str, str]] | None:
    if not shutil.which("cargo"):
        return None
    meta = json.loads(
        subprocess.run(
            [
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--filter-platform",
                linux_target(),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    members = set(meta["workspace_members"])

    def is_proc_macro(pkg: dict) -> bool:
        return bool(pkg["targets"]) and all(
            "proc-macro" in t["kind"] for t in pkg["targets"]
        )

    shipped: set[str] = set()
    pending = list(members)
    while pending:
        current = pending.pop()
        for dep in nodes[current]["deps"]:
            normal = any(k["kind"] is None for k in dep["dep_kinds"])
            pkg = packages[dep["pkg"]]
            if not normal or is_proc_macro(pkg) or dep["pkg"] in shipped:
                continue
            shipped.add(dep["pkg"])
            pending.append(dep["pkg"])

    return {(packages[pid]["name"], packages[pid]["version"]) for pid in shipped - members}


def cargo_components() -> list[dict]:
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    allowed = shipped_cargo_keys()
    items = []
    for pkg in lock.get("package", []):
        name = pkg["name"]
        version = pkg["version"]
        if pkg.get("source") is None:
            continue
        if allowed is not None and (name, version) not in allowed:
            continue
        purl = f"pkg:cargo/{quote(name, safe='')}@{quote(version, safe='')}"
        comp: dict = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": purl,
            "bom-ref": purl,
        }
        if "checksum" in pkg:
            comp["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"]}]
        items.append(comp)
    return items


def npm_components() -> list[dict]:
    lock = json.loads((ROOT / "frontend/package-lock.json").read_text(encoding="utf-8"))
    items = []
    seen: set[tuple[str, str]] = set()
    for path, meta in sorted(lock.get("packages", {}).items()):
        if not path or not path.startswith("node_modules/"):
            continue
        # Exclude build/test-only devDependencies that never ship in the web bundle.
        if meta.get("dev") or meta.get("devOptional"):
            continue
        version = meta.get("version")
        if not version:
            continue
        raw_name = path.rsplit("node_modules/", 1)[-1]
        if (raw_name, version) in seen:
            continue
        seen.add((raw_name, version))
        if raw_name.startswith("@") and "/" in raw_name:
            scope, pkg = raw_name.split("/", 1)
            purl = f"pkg:npm/{quote(scope, safe='')}/{quote(pkg, safe='')}@{quote(version, safe='')}"
        else:
            purl = f"pkg:npm/{quote(raw_name, safe='')}@{quote(version, safe='')}"
        comp: dict = {
            "type": "library",
            "name": raw_name,
            "version": version,
            "purl": purl,
            "bom-ref": purl,
        }
        items.append(comp)
    return items


def build_sbom() -> dict:
    version = workspace_version()
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch and re.fullmatch(r"\d+", epoch):
        ts = datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        ts = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    components = sorted(
        cargo_components() + npm_components(),
        key=lambda c: (c["purl"], c["version"]),
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": {
                "type": "application",
                "name": "linuxpilot",
                "version": version,
                "licenses": [{"license": {"id": "MIT"}}],
                "purl": f"pkg:generic/linuxpilot@{quote(version, safe='')}",
            },
        },
        "components": components,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", "-o", required=True, help="Output CycloneDX JSON path")
    args = parser.parse_args()

    sbom = build_sbom()
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(
        f"Wrote CycloneDX 1.5 SBOM to {out_path} ({len(sbom['components'])} runtime components, version {sbom['metadata']['component']['version']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
