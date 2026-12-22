"""Validate explicitly supplied, unverified AppImage display metadata."""
import base64
import json
import re
import struct
import unicodedata

MAX_SIDECAR = 256 * 1024
MAX_ICON = 192 * 1024
FIELDS = ('name', 'version', 'publisher')


def validate(data):
    """Return bounded display values from a JSON object, rejecting unknown keys."""
    if isinstance(data, bytes):
        if len(data) > MAX_SIDECAR:
            raise ValueError('metadata sidecar too large')
        data = data.decode('utf-8')
    if isinstance(data, str):
        if len(data.encode('utf-8')) > MAX_SIDECAR:
            raise ValueError('metadata sidecar too large')
        data = json.loads(data)
    if not isinstance(data, dict) or set(data) - {*FIELDS, 'icon'}:
        raise ValueError('metadata must be an object containing only name, version, publisher, and icon')
    result = {}
    for field in FIELDS:
        value = data.get(field, '')
        if not isinstance(value, str) or len(value) > 160 or any(unicodedata.category(c).startswith('C') for c in value):
            raise ValueError(f'invalid metadata {field}')
        result[field] = value.strip()
    icon = data.get('icon', '')
    if not isinstance(icon, str) or len(icon) > MAX_ICON * 2:
        raise ValueError('invalid metadata icon')
    if icon:
        match = re.fullmatch(r'data:image/(png);base64,([A-Za-z0-9+/]+={0,2})', icon)
        if not match:
            raise ValueError('icon must be a base64 PNG data URI')
        raw = base64.b64decode(match.group(2), validate=True)
        if len(raw) > MAX_ICON:
            raise ValueError('metadata icon too large')
        if (len(raw) < 33 or not raw.startswith(b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR')
                or not all(1 <= n <= 128 for n in struct.unpack('>II', raw[16:24]))):
            raise ValueError('expected PNG icon up to 128x128')
        result['icon'] = icon
    else:
        result['icon'] = ''
    result['verification'] = 'Unverified operator-supplied metadata'
    return result
