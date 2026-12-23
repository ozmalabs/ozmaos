"""Policy for retained evidence paths in local and hosted-checkout validation."""

from hashlib import sha256
from pathlib import Path

O1_SOURCE = Path('/applications/data/projects/ozma-wt/controller-o1-backend/ozma-capability-workload/tests/ozmad_o1_dev_endpoint.rs')
O1_SHA256 = 'af758298f44dc0d459b28ce936d90af6410467d54770c4215388432fbaeb23a3'


def hosted_source_matches(item_id, path, source, *, ci_mode):
    """Accept only the exact controller test bytes as alternate A4 source evidence."""
    if not ci_mode or not source or item_id != 'a4-dispatch-to-workload-pilot' or path != O1_SOURCE:
        return False
    candidate = Path(source)
    return (candidate.is_file() and not candidate.is_symlink()
            and sha256(candidate.read_bytes()).hexdigest() == O1_SHA256)


def may_skip_missing_absolute_evidence(path: str | Path, *, ci_mode: bool) -> bool:
    """Allow CI to note absent host-local artifacts while keeping source paths strict."""
    candidate = Path(path)
    # Retained evidence artifacts are written under this project-specific
    # temporary namespace. Do not let an arbitrary absolute path become an
    # unchecked exception in hosted validation.
    return (
        ci_mode
        and candidate.is_absolute()
        and len(candidate.parts) > 2
        and candidate.parts[1] == "tmp"
        and candidate.parts[2].startswith("ozmaos-")
    )


def is_workspace_contained_evidence(path: str | Path, workspace_root: str | Path) -> bool:
    """Require relative evidence paths to resolve within the checked workspace."""
    candidate = Path(path)
    if candidate.is_absolute():
        return False
    root = Path(workspace_root).resolve()
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        return False
    return True
