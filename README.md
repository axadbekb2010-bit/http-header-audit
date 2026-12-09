# http-header-audit

Audit response headers for common browser security configuration gaps.

Review a saved response-header capture locally during website development.

## Run

Requires Node.js 22 or newer. No dependencies, installation, account, or network access required.

```sh
node cli.mjs example.json
# Or pipe a JSON request to stdin:
node cli.mjs < example.json
node --test
```

## Input

headers is an object of HTTP header names and string values. Names are case insensitive.

```json
{
  "headers": {}
}
```

## Output

```json
{
  "checked": 5,
  "findings": [
    {
      "header": "content-security-policy",
      "issue": "missing"
    },
    {
      "header": "x-content-type-options",
      "issue": "expected nosniff"
    },
    {
      "header": "referrer-policy",
      "issue": "missing"
    },
    {
      "header": "strict-transport-security",
      "issue": "positive max-age missing"
    },
    {
      "header": "permissions-policy",
      "issue": "missing"
    }
  ]
}
```

A list of findings with header and issue, and a checked header count.

## Library

```js
import { run } from "./index.mjs";
const result = await run({ headers: {} });
```

The CLI accepts a UTF-8 JSON file path as its only argument, or reads JSON from standard input. It writes JSON to stdout. Invalid input produces an error on stderr and exit code 1. It does not modify input files.

## Scope and limits

A conservative configuration lint, not a vulnerability scanner. No network requests. CSP checking only verifies presence of default-src; HSTS checks only positive max-age.

Version 0.1.0 is an initial implementation. Review results before using them in a production workflow.

## Development

Run `node --test` after changes. Tests cover examples, edge cases, invalid input, and the CLI protocol. Contributions should include a reproducible example and a regression test.

## License

MIT. See [LICENSE](LICENSE).
