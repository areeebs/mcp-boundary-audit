# MCP Boundary Audit

Audit MCP tool catalogs and call traces for missing trust, provenance, and authorization evidence.

This is a protocol-boundary audit utility, not an MCP server or client. Feed it an exported catalog and synthetic or redacted call events. It checks declared server identity, tool descriptions, annotation completeness, authorization evidence, and whether each result is explicitly treated as untrusted input.

MCP annotations are metadata hints; this tool never treats them as an enforcement mechanism. The output distinguishes missing evidence from an exploit verdict.

## Install and run

Requires Python 3.11 or newer. The tool uses only the standard library.

~~~sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
mcp-boundary-audit examples/input.json
~~~

Run the regression suite:

~~~sh
python -m unittest discover -s tests -v
~~~

## Design constraints

This project is a local, deterministic analysis component. It does not call a model, contact a provider, or make changes to external systems. Findings are evidence for review, not a guarantee that an application is safe.

## References

- [MCP specification, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28)
- [MCP security and trust considerations](https://modelcontextprotocol.io/specification/2026-07-28#security-and-trust-safety)

## License

MIT. See LICENSE.
