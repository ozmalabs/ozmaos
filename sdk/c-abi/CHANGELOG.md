# Changelog

## ABI 1.17

- Added typed C and C++ helpers for file-entry create (operation 46) and move
  (operation 47), with payloads `{item,path,replace}` and `{from,to,replace}`.
- Exact retries preserve the operation and payload, so the Unix and Windows
  transports derive the same request ID. Callers should resend the original
  arguments after an ambiguous reply.
- The OzmaOS local and Windows development providers implement operations
  46–47 with owner-scoped durable receipts. This does not qualify a production
  service or provider.
