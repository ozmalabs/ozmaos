# Owned process-memory formatting

The browser passes a single integer in KiB to the host formatter. Its domain
is 0 through 4,294,967,295. Rounding to one decimal place uses half-up integer
arithmetic. The maximum numerator fits exactly in a JS number. No web page
receives the sampled value, a native function or a privileged JS object.

The Ozagia review records every syntax-tree child, operator and literal.
Run `"$PY" -B graph/memory/review.py` from the app directory using an Ozagia
Python environment. The review rejects syntax recovery and checks the JS
and tree pins in the Rust selector. A changed source is rejected. A valid
source with a mismatched tree falls back to JSC before dispatch. The browser
uses the native formatter only on explicit opt-in. No dispatch is repeated
after an error.

`./target/release/ozma-browser --profile-memory-format` checks 4,096 cases
including all KiB residues near the domain limits and signed boundary. It
then measures eight alternating warmed batches per implementation. Each path
materializes and consumes an owned string. The JSC path includes bridge costs;
the measurements exclude process sampling, rendering, and per-call dispatch
verification. The small operation is not a claim about page JS or overall
browser speed. The diagnostic does not enable a new default.
