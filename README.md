# the-tooler
Website with useful tools

Everything runs client-side in the browser: no backend, no API keys, no third-party libraries, nothing you type is sent anywhere.

## Dev Utilities
- **JSON Formatter**: format, minify, validate, sort keys
- **Base64**: encode/decode (UTF-8 safe, optional URL-safe alphabet)
- **URL Encode/Decode**: component or full-URL encoding
- **JWT Decoder**: header, payload and `iat`/`nbf`/`exp` times (signature is not verified)
- **Regex Tester**: JavaScript regex with live highlighting, capture and named groups
- **Epoch Converter**: Unix timestamp (seconds/ms auto-detected) to date and back
- **UUID Generator**: bulk v4 UUIDs

## Infra & Security
- **CIDR Calculator**: network, broadcast, masks, host range and range type for IPv4
- **Chmod Calculator**: permission checkboxes to octal/symbolic and back
- **Cron Parser**: field breakdown plus the next scheduled runs
- **Hash Generator**: SHA-1/256/384/512 via the Web Crypto API
- **Password Generator**: cryptographically random, with entropy estimate

## Development
Open `index.html` in a browser. The tool logic lives in `tools.js`; its pure functions are exported under Node, so they can be unit-tested with `require('./tools.js')`.
