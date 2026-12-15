# Changelog

## ABI 1.17

- Added typed C and C++ helpers for file-entry create (operation 46) and move
  (operation 47), with payloads `{item,path,replace}` and `{from,to,replace}`.
- Exact retries preserve the operation and payload, so the Unix and Windows
  transports derive the same request ID. Callers should resend the original
  arguments after an ambiguous reply.
- This is client ABI support only. Current server providers do not implement
  operations 46–47 and may return `Unsupported` until the server slice lands.
