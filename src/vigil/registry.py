"""Module registration and selection."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .models import Finding, ScanContext

ModuleFn = Callable[[ScanContext], list[Finding]]


@dataclass(frozen=True)
class ModuleSpec:
    name: str
    title: str
    fn: ModuleFn


_registry: dict[str, ModuleSpec] = {}


def module(name: str, title: str) -> Callable[[ModuleFn], ModuleFn]:
    def decorator(fn: ModuleFn) -> ModuleFn:
        if name in _registry:
            raise ValueError(f"duplicate module name: {name!r}")
        _registry[name] = ModuleSpec(name=name, title=title, fn=fn)
        return fn
    return decorator


def all_modules() -> list[ModuleSpec]:
    return list(_registry.values())


def names() -> list[str]:
    return list(_registry)


def select(only: list[str] | None = None, skip: set[str] | None = None) -> list[ModuleSpec]:
    skip = skip or set()
    if only:
        unknown = [name for name in only if name not in _registry]
        if unknown:
            raise ValueError(
                f"unknown module(s): {', '.join(unknown)}; available: {', '.join(_registry)}"
            )
        allowed = set(only)
        chosen = [spec for spec in _registry.values() if spec.name in allowed]
    else:
        chosen = list(_registry.values())
    return [spec for spec in chosen if spec.name not in skip]