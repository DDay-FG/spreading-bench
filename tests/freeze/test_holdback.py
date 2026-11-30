import pytest

from spreading_bench.freeze.holdback import HoldbackDecision, HoldbackOwnerError


def test_only_darrell_can_release_private_test() -> None:
    decision = HoldbackDecision(owner="Darrell", state="private", partition_hashes=("a" * 64,))
    with pytest.raises(HoldbackOwnerError):
        decision.release(actor="agent")
    released = decision.release(actor="Darrell")
    assert released.state == "released"


def test_public_view_contains_hashes_without_private_records() -> None:
    decision = HoldbackDecision(owner="Darrell", partition_hashes=("a" * 64, "b" * 64))
    assert decision.public_view() == {
        "owner": "Darrell",
        "state": "private",
        "partition_hashes": ["a" * 64, "b" * 64],
    }
