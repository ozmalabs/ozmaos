"""Compare the ozmad admission fixture with a published SDK reservation set."""

import json
import tempfile
from pathlib import Path

from ozma_sdk.delta_account_lease import AccountLeases


def main():
    fixture = (
        Path(__file__).resolve().parents[1]
        / "core/ozmad/tests/fixtures/account-leases-v1.json"
    )
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        authority = AccountLeases(
            root / "authority.db",
            initialize=True,
            resources=["seat:0", "seat:1"],
            roles={"occupant": ["launch", "use"], "auditor": ["read"]},
            conflicts=[["occupant", "auditor"]],
            authenticate=lambda: "admin",
            may_manage=lambda actor: actor == "admin",
            stopped=lambda: False,
            clock=lambda: 100,
        )
        authority.grant("owner:local", "seat:0", "occupant")
        if authority.available() != ["seat:1"]:
            raise RuntimeError("permanent lease changed another seat")
        authority.grant("Y", "seat:1", "auditor", ttl_ms=10)
        output = root / "snapshot.json"
        authority.publish(output)
        if json.loads(output.read_bytes()) != json.loads(fixture.read_bytes()):
            raise RuntimeError("SDK and ozmad account lease contracts differ")


if __name__ == "__main__":
    main()
