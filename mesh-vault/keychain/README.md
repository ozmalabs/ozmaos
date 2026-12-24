# Linux Secret Service compatibility

Run `python3 -B linux.py` with `libsecret-1.so.0`, `gnome-keyring-daemon`,
`gdbus` and `dbus-run-session`. The trial creates an independent bus without
activation directories, a private home and XDG paths. It checks the endpoint
and service owner PID before using a random item in the volatile session
collection. Fixed synthetic markers exercise store, lookup, replacement,
removal and confirmed absence. No ambient desktop login or unlock is used.

The trial establishes neither persistent custody nor revision CAS, rollback
detection or broker revocation. It cannot serve production requests.
