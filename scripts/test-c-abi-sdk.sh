#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cd "$ROOT"
cargo build -p ozmaos-sdk-c-abi
cargo build -p ozmaos-sdk-c-abi --example fake_unix_broker
cc -std=c11 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  sdk/c-abi/tests/c_smoke.c \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/c-abi-smoke"
"$TMP_DIR/c-abi-smoke"
cc -std=c11 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  sdk/c-abi/tests/c_collaboration.c \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/c-collaboration-test"
"$TMP_DIR/c-collaboration-test"
cc -std=c11 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  sdk/c-abi/tests/c_file_entries.c \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/c-file-entries-test"
"$TMP_DIR/c-file-entries-test"
cc -std=c11 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  sdk/c-abi/examples/fake_settings_client.c \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/c-abi-example"
EXAMPLE_OUTPUT="$("$TMP_DIR/c-abi-example")"
test "$EXAMPLE_OUTPUT" = '{"value":"dark"}'
g++ -std=c++17 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  sdk/c-abi/examples/fake_settings_client.cpp \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/cpp-abi-example"
CPP_EXAMPLE_OUTPUT="$("$TMP_DIR/cpp-abi-example")"
test "$CPP_EXAMPLE_OUTPUT" = '{"value":"dark"}'
g++ -std=c++17 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  sdk/c-abi/tests/cpp_residency.cpp \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/cpp-residency-test"
"$TMP_DIR/cpp-residency-test"
g++ -std=c++17 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  sdk/c-abi/tests/cpp_logs.cpp \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/cpp-logs-test"
"$TMP_DIR/cpp-logs-test"
g++ -std=c++17 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  sdk/c-abi/tests/cpp_collaboration.cpp \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/cpp-collaboration-test"
"$TMP_DIR/cpp-collaboration-test"
g++ -std=c++17 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  sdk/c-abi/tests/cpp_file_entries.cpp \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/cpp-file-entries-test"
"$TMP_DIR/cpp-file-entries-test"
cc -std=c11 -Wall -Wextra -Werror -I sdk/c-abi/include \
  -c sdk/c-abi/examples/unix_settings_client.c \
  -o "$TMP_DIR/unix-provider-example.o"
cc -D_WIN32 -std=c11 -Wall -Wextra -Werror -I sdk/c-abi/include \
  -c sdk/c-abi/examples/windows_pipe_settings_client.c \
  -o "$TMP_DIR/windows-pipe-example.o"
cc -std=c11 -Wall -Wextra -Werror -I sdk/c-abi/include \
  sdk/c-abi/examples/unix_provider_e2e.c \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi -o "$TMP_DIR/unix-provider-e2e"
SOCKET="$TMP_DIR/fake-broker.sock"
target/debug/examples/fake_unix_broker "$SOCKET" >"$TMP_DIR/fake-broker.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
  if [[ -S "$SOCKET" ]]; then break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then cat "$TMP_DIR/fake-broker.log"; exit 1; fi
  sleep 0.01
done
test -S "$SOCKET"
"$TMP_DIR/unix-provider-e2e" "$SOCKET"
wait "$SERVER_PID"
SERVER_PID=""
echo 'result=passed Linux development C ABI smoke with fake provider'
