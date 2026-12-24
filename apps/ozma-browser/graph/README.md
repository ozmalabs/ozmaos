# B3: offline review of the owned start operation

From `apps/ozma-browser`, with `rustc` on PATH (edition 2021, Rust 1.65+):

```sh
PY=/path/to/ozagia/.venv/bin/python
"$PY" -B graph/test_graph.py -v
"$PY" -B graph/extract.py | cmp - graph/evidence.json
```

To join a local release profile:

```sh
./target/release/ozma-browser --profile-js > target/profile.json
"$PY" -B graph/extract.py --profile target/profile.json
```

Success writes one compact JSON object to stdout. `profile_matched` is `null`
in the checked-in unprofiled evidence and `true` for a matching profile.
Only the top-level `source_sha256` (64 lowercase hex digits) participates.
The join checks claimed source identity only; it cannot authenticate a run,
attribute timing to individual nodes or verify the profile's other fields.
Missing, malformed, duplicate or mismatched identities fail with nonzero exit
and no graph. Tests use synthetic profiles. Keep raw profiles local.

## Review boundary

The CLI reads fixed `src/start.js` and `src/home.html` inputs. Python checks
B1's full `review_start.projection`, `start.graph` and engine digest declaration,
then extracts named syntax nodes with `ozagia.index.js_bindings.parse`.
It hashes raw bytes, counts HTML start tags and rejects obvious active markup.
Rust independently pins both digests, matches the profile and builds the graph
from preorder syntax facts. The exact template pin is essential: the HTML
parser is a simple guard, not a browser security validator. The home record
summarizes the reviewed static template before substitution; it contains no
script operations. The host uses the separate JS operation. Changes, including
whitespace, need fresh review of the pins, syntax assumptions and evidence.

The standalone compiler output lives in a temporary directory here. No page
capture, source execution, injection, browser changes or placement decisions
are involved. Only fixed labels, structural numbers, identity hashes and join
status enter evidence. Source text, names, literal values, URLs, file paths
and arbitrary profile fields are omitted. Hashes remain linkable identifiers.

## Reading schema 1

* Nodes are `[named_preorder_id, kind, one_based_line]`. Gaps omit syntax
  details. Edges are `[from, relation, to]`. The top-level reference resolves
  to the declared function; it is not a call.
* `entry` starts the function body. Each `if` tests a conjunction: `test`
  points to `ge` (`>=`), whose true result gates `lt` (`<`). Edges from the
  `if` describe the combined outcome. A false result reaches the next guard
  or final return because each true branch returns. `value` links a return
  to its string. This models the pinned guard-return pattern only, without
  general control-flow, alias, exception or data-flow analysis.
* `potential_allocation_sites` lists function creation and string literal
  node IDs. Engines may intern or reuse strings and optimize function objects.
  These are candidates only; no allocation count, size, lifetime or execution
  frequency is inferred. Native host and DOM allocations are outside scope.
