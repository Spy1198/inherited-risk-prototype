# SPDX-License-Identifier: Apache-2.0
"""Read what an application declares and ships, from uv.lock or package-lock.json.

"Runtime" means reachable from the app's normal dependencies. Development-only
packages are kept but marked, because they don't reach the app's users.
Environment markers are not evaluated: a Windows-only package counts as runtime.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field

EXACT_NPM = re.compile(r"^v?=?\s*\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")


@dataclass
class Direct:
    name: str
    version: str
    spec: str  # as declared, "" when there is no constraint
    exact: bool  # the declaration itself allows only one version


@dataclass
class Lock:
    system: str  # "pypi" or "npm"
    direct: list[Direct] = field(default_factory=list)
    packages: dict[tuple[str, str], bool] = field(default_factory=dict)  # (name, version) -> runtime?
    gaps: list[str] = field(default_factory=list)

    def runtime(self) -> list[tuple[str, str]]:
        return sorted(k for k, is_runtime in self.packages.items() if is_runtime)


def parse(filename: str, text: str) -> Lock:
    if filename.endswith("uv.lock"):
        return parse_uv(text)
    if filename.endswith("package-lock.json"):
        return parse_npm(text)
    raise ValueError(f"unsupported lockfile: {filename}")


def _exact_pep440(spec: str) -> bool:
    return bool(re.match(r"^===?\s*[^*,\s]+$", spec.strip()))


def parse_uv(text: str) -> Lock:
    packages = tomllib.loads(text).get("package", [])
    lock = Lock("pypi")
    roots = [p for p in packages if "." in (p["source"].get("editable"), p["source"].get("virtual"))]
    if len(roots) != 1:
        raise ValueError(f"expected one root package in uv.lock, found {len(roots)}")
    root = roots[0]
    by_name: dict[str, list[dict]] = {}
    for p in packages:
        by_name.setdefault(p["name"], []).append(p)

    def resolve(dep: dict) -> list[dict]:
        # uv adds a version (or source) only when the name alone is ambiguous
        return [p for p in by_name.get(dep["name"], [])
                if dep.get("version") in (None, p.get("version")) and dep.get("source") in (None, p["source"])]

    seen: set[int] = set()
    seen_extras: set[tuple[int, str]] = set()
    todo = list(root.get("dependencies", []))
    while todo:
        dep = todo.pop()
        found = resolve(dep)
        if not found:
            lock.gaps.append(f"{dep['name']}: listed as a dependency but not in the lockfile")
        for p in found:
            if id(p) not in seen:
                seen.add(id(p))
                todo += p.get("dependencies", [])
            for extra in dep.get("extra", []):
                if (id(p), extra) not in seen_extras:
                    seen_extras.add((id(p), extra))
                    todo += p.get("optional-dependencies", {}).get(extra, [])

    for p in packages:
        if p is root:
            continue
        if "registry" not in p["source"]:
            lock.gaps.append(f"{p['name']}: not from a package registry ({', '.join(p['source'])}), skipped")
            continue
        key = (p["name"], p["version"])
        lock.packages[key] = lock.packages.get(key, False) or id(p) in seen

    specs: dict[str, list[str]] = {}
    for req in root.get("metadata", {}).get("requires-dist", []):
        if "extra ==" not in req.get("marker", ""):
            specs.setdefault(req["name"], []).append(req.get("specifier", ""))
    direct: dict[tuple[str, str], Direct] = {}
    for dep in root.get("dependencies", []):
        spec = " or ".join(sorted(set(specs.get(dep["name"], [""]))))
        for p in resolve(dep):
            if "registry" in p["source"]:
                key = (p["name"], p["version"])
                direct[key] = Direct(*key, spec, _exact_pep440(spec))
    lock.direct = [direct[k] for k in sorted(direct)]
    return lock


def parse_npm(text: str) -> Lock:
    data = json.loads(text)
    if "packages" not in data:
        raise ValueError("package-lock.json has no 'packages' (lockfileVersion 1 is not supported)")
    entries = data["packages"]
    lock = Lock("npm")
    for path, e in entries.items():
        if "node_modules/" not in path or e.get("link"):
            continue  # the app itself, or a workspace folder
        name = e.get("name") or path.rsplit("node_modules/", 1)[1]
        resolved = e.get("resolved", "")
        if resolved and "registry.npmjs.org/" not in resolved:
            lock.gaps.append(f"{name}: not from the npm registry ({resolved.split('#')[0]}), skipped")
            continue
        key = (name, e["version"])
        lock.packages[key] = lock.packages.get(key, False) or not e.get("dev", False)

    root = entries[""]
    declared = {**root.get("dependencies", {}), **root.get("optionalDependencies", {})}
    for alias, spec in sorted(declared.items()):
        e = entries.get(f"node_modules/{alias}")
        if e is None:
            lock.gaps.append(f"{alias}: declared but not in the lockfile")
            continue
        key = (e.get("name") or alias, e.get("version", ""))
        if key in lock.packages:
            lock.direct.append(Direct(*key, spec, bool(EXACT_NPM.match(spec))))
    return lock
