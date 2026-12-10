# SDK semantic conformance runner

[`scripts/run-sdk-conformance.py`](../scripts/run-sdk-conformance.py) executes
focused SDK admission and fake-broker cases. It checks provider/local/manifest
grant intersection, policy-derived caller and owner identity, denial before
side effects, exact admission replay, optional settings denial, lost-reply
receipt replay, and C ABI typed broker-fault preservation. Every Rust selector
must match and pass at least one test. The optional JSON report records exact
commands, tool versions, and source/contract fixture hashes.

The runner validates the shared broker-fault fixture and verifies the Rust C
ABI status mapping. The separate schema/wire runner owns canonical wire vectors
and Linux C/C++ transport execution, so those results should be read alongside
this SDK semantic report.

This is development evidence. The admission and app cases use local policy and
fake-broker fixtures, not authenticated discovery or production authority.
Native Windows/macOS runtime backends, host authorization, generated language
bindings, and production transport security remain unqualified.
