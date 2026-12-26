import pytest

from vio.migration import Migration, Mode, Step, UnsafeMigration, compatible
from vio.simulator import DEPENDENCIES


@pytest.mark.parametrize("left,right,expected", [
    (Mode.CLASSICAL, Mode.CLASSICAL, True),
    (Mode.CLASSICAL, Mode.HYBRID, True),
    (Mode.CLASSICAL, Mode.POST_QUANTUM, False),
    (Mode.HYBRID, Mode.HYBRID, True),
    (Mode.HYBRID, Mode.POST_QUANTUM, True),
    (Mode.POST_QUANTUM, Mode.POST_QUANTUM, True),
])
def test_compatibility_matrix(left, right, expected):
    assert compatible(left, right) is expected
    assert compatible(right, left) is expected


def test_plan_maintains_every_dependency_at_each_step():
    migration = Migration(DEPENDENCIES)
    target = dict.fromkeys(DEPENDENCIES, Mode.POST_QUANTUM)
    plan = migration.plan(target)
    assert len(plan) == 2 * len(DEPENDENCIES)
    assert plan == migration.plan(target)
    for step in plan:
        migration.apply(step)
        modes = migration.modes
        assert all(compatible(modes[caller], modes[dependency])
                   for caller, dependencies in DEPENDENCIES.items()
                   for dependency in dependencies)
    assert migration.modes == target
    assert migration.plan(target) == []


def test_custom_topology_supports_partial_targets():
    migration = Migration({"edge": ("core",), "core": (), "isolated": ()})
    target = {"edge": Mode.POST_QUANTUM, "core": Mode.HYBRID, "isolated": Mode.CLASSICAL}
    plan = migration.plan(target)
    assert plan.index(Step("core", Mode.HYBRID)) < plan.index(Step("edge", Mode.POST_QUANTUM))
    assert len(plan) == 3
    for step in plan:
        migration.apply(step)
    assert migration.modes == target
    with pytest.raises(UnsafeMigration, match="downgrade"):
        migration.plan(dict.fromkeys(target, Mode.CLASSICAL))


def test_unsafe_goal_and_steps_are_rejected_without_mutation():
    migration = Migration(DEPENDENCIES)
    initial = migration.modes
    with pytest.raises(UnsafeMigration, match="cannot communicate"):
        migration.plan({**initial, "gateway": Mode.POST_QUANTUM})
    with pytest.raises(UnsafeMigration, match="cannot communicate"):
        migration.apply(Step("gateway", Mode.POST_QUANTUM))
    with pytest.raises(UnsafeMigration, match="one capability mode"):
        Migration({"solo": ()}).apply(Step("solo", Mode.POST_QUANTUM))
    assert migration.modes == initial


@pytest.mark.parametrize("dependencies", [{}, {"a": ("missing",)}, {"a": ("b",), "b": ("a",)}])
def test_invalid_dependency_graphs(dependencies):
    with pytest.raises(ValueError):
        Migration(dependencies)
