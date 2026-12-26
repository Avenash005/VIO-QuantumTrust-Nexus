"""Dependency checks and scheduling for simulated capability labels."""

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

import networkx as nx


class Mode(StrEnum):
    CLASSICAL = "classical"
    HYBRID = "hybrid"
    POST_QUANTUM = "post-quantum"


CAPABILITIES = {
    Mode.CLASSICAL: frozenset({Mode.CLASSICAL}),
    Mode.HYBRID: frozenset({Mode.CLASSICAL, Mode.POST_QUANTUM}),
    Mode.POST_QUANTUM: frozenset({Mode.POST_QUANTUM}),
}
UPGRADE = {Mode.CLASSICAL: Mode.HYBRID, Mode.HYBRID: Mode.POST_QUANTUM}
ORDER = {mode: rank for rank, mode in enumerate(Mode)}


def compatible(left: Mode, right: Mode) -> bool:
    return bool(CAPABILITIES[left] & CAPABILITIES[right])


class UnsafeMigration(ValueError):
    pass


class MigrationFailed(RuntimeError):
    pass


@dataclass(frozen=True)
class Step:
    service: str
    mode: Mode


class Migration:
    def __init__(self, dependencies: Mapping[str, tuple[str, ...]],
                 initial: Mapping[str, Mode] | None = None):
        graph = nx.DiGraph(dependencies)
        if not dependencies or set(graph) != set(dependencies):
            raise ValueError("Declare every service, including dependencies")
        if not nx.is_directed_acyclic_graph(graph):
            raise ValueError("Service dependencies must be acyclic")
        self._services = tuple(sorted(graph))
        self._edges = tuple(sorted(graph.edges))
        self._modes = self._profile(initial if initial is not None else
                                    dict.fromkeys(self._services, Mode.CLASSICAL))
        self._require_compatible(self._modes)

    @property
    def modes(self) -> dict[str, Mode]:
        return self._modes.copy()

    def accepts(self, service: str, client: Mode) -> bool:
        return compatible(self._modes[service], client)

    def _profile(self, modes: Mapping[str, Mode]) -> dict[str, Mode]:
        if set(modes) != set(self._services):
            raise ValueError("Provide one capability mode per service")
        return {service: Mode(modes[service]) for service in self._services}

    def _conflict(self, modes: Mapping[str, Mode]) -> tuple[str, str] | None:
        return next(((caller, dependency) for caller, dependency in self._edges
                     if not compatible(modes[caller], modes[dependency])), None)

    def _require_compatible(self, modes: Mapping[str, Mode]) -> None:
        edge = self._conflict(modes)
        if edge is not None:
            caller, dependency = edge
            raise UnsafeMigration(f"{caller} cannot communicate with {dependency}")

    def plan(self, target: Mapping[str, Mode]) -> list[Step]:
        goal = self._profile(target)
        self._require_compatible(goal)
        if any(ORDER[goal[service]] < ORDER[mode]
               for service, mode in self._modes.items()):
            raise UnsafeMigration("Target requires a downgrade")
        # Check every live dependency after each single-service change. The first
        # path found is shortest, with service name breaking ties deterministically.
        pending = deque([(self._modes, [])])
        seen = {tuple(self._modes.values())}
        while pending:
            modes, steps = pending.popleft()
            if modes == goal:
                return steps
            for service, mode in modes.items():
                if mode == goal[service]:
                    continue
                next_mode = UPGRADE[mode]
                candidate = {**modes, service: next_mode}
                state = tuple(candidate.values())
                if state in seen or self._conflict(candidate):
                    continue
                seen.add(state)
                pending.append((candidate, [*steps, Step(service, next_mode)]))
        raise UnsafeMigration("Target is unreachable with forward migrations")

    def apply(self, step: Step, *, deployment_succeeds: bool = True) -> None:
        current = self._modes[step.service]
        mode = Mode(step.mode)
        candidate = {**self._modes, step.service: mode}
        self._require_compatible(candidate)
        if UPGRADE.get(current) != mode:
            raise UnsafeMigration("Migration must advance one capability mode")
        # Publish the new mode only after the simulated deployment check passes.
        if not deployment_succeeds:
            raise MigrationFailed(f"{step.service} failed to enter {mode}")
        self._modes = candidate
