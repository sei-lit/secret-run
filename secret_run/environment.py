"""The environment a command starts with: nothing from the parent unless the declaration allows it."""

from __future__ import annotations

from collections.abc import Iterable, Mapping


def build_env(parent: Mapping[str, str], passthrough: Iterable[str], secrets: Mapping[str, str]) -> dict[str, str]:
    env = {name: parent[name] for name in passthrough if name in parent}
    env.update(secrets)
    return env
