# SBOMVuln

> Audit CycloneDX and SPDX SBOMs in CI for NTIA and EU CRA compliance, PURL validity, and VEX triage.

**Live Browser Tool, Rule Docs & Hosted Team Workspaces:** [https://sbomvuln.borean.dev](https://sbomvuln.borean.dev)

## Quick Start (CLI)

```bash
bun run src/cli.ts --help
```

## GitHub Action

```yaml
- uses: borean-dev/sbomvuln@v1
```

## Model Context Protocol (MCP) Server

Run natively over stdio under Node (`node` via the `.mcpb` Desktop Extension in Releases) or `bun run src/mcp.ts`:

- `audit_sbom_compliance`
- `triage_sbom_vex`

## Zero Dependencies

Pure TypeScript engine and MCP stdio server — zero runtime npm dependencies.

## License

MIT — © 2026 [Borea](https://borean.dev)
