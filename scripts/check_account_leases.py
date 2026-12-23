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
        output = root / "snapshot.json"
        authority = AccountLeases(
            root / "authority.db",
            publication_path=output,
            initialize=True,
            resources=["seat:0", "seat:1"],
            roles={"occupant": ["launch", "use"], "auditor": ["read"]},
            conflicts=[["occupant", "auditor"]],
            authenticate=lambda: "admin",
            may_manage=lambda actor: actor == "admin",
            stopped=lambda: False,
            clock=lambda: 100,
        )
        with authority.publisher():
            authority.grant("owner:local", "seat:0", "occupant")
            if authority.available() != ["seat:1"]:
                raise RuntimeError("permanent lease changed another seat")
            authority.grant("Y", "seat:1", "auditor", ttl_ms=10)
            if json.loads(output.read_bytes()) != json.loads(fixture.read_bytes()):
                raise RuntimeError("SDK and ozmad account lease contracts differ")
            authority.renew("seat:1", 3, ttl_ms=20)
            refreshed = json.loads(output.read_bytes())
            if (
                refreshed["revision"] != 4
                or refreshed["leases"][1]["generation"] != 3
                or refreshed["leases"][1]["expiresAt"] != 120
            ):
                raise RuntimeError("renewal failed to preserve seat generation")
            authority.revoke("seat:0", 2)
            if any(
                l["resource"] == "seat:0"
                for l in json.loads(output.read_bytes())["leases"]
            ):
                raise RuntimeError("revoked seat still published")
        if output.exists():
            raise RuntimeError("publisher failed to withdraw snapshot")


if __name__ == "__main__":
    main()
