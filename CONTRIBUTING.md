# Contributing

Every change must leave `npm test` passing.

## Set up

```bash
npm ci
npm test
```

`npm test` runs four checks in order:

| Check | Script | Fails when |
|---|---|---|
| Validator self-test | `tools/test-validator.js` | The validator stops catching known-bad queries |
| Query validation | `tools/validate-kql.js` | A query has a syntax, table, column or type error, or its header is wrong |
| ARM template | `tools/build-arm-template.js --check` | `deploy/artex-sentinel-content.json` is out of date |
| Documentation | `tools/check-docs.js` | A link is broken, or a code excerpt or diagram no longer matches its source |

## Add or change a hunt

1. Put the `.kql` file under `queries/sentinel/` or `queries/defender-xdr/`.
2. Start it with the comment header the other files use. The `Tables` line must list exactly the tables the query uses.
3. Put thresholds in `let` statements at the top.
4. Mark the basis: **Reported** with the source, or **Judgment**.
5. Add an entry to `queries/manifest.json`.
6. Link the file from a guide in `docs/`.
7. Run `npm run build:arm`, then `npm test`.

## Add a table

1. Add the table name to `TABLES` in `tools/build-schema.js`.
2. Rebuild the schema as described in [docs/validation.md](docs/validation.md).
3. For a table that exists only in Defender XDR, add it to `schemas/defender-xdr-extra.json` with the Microsoft Learn page it came from.

## Change a diagram

1. Edit the `.mmd` file in `diagrams/`.
2. Copy the same text into the `mermaid` block of the guide that shows it. `check-docs.js` fails if the two differ.
3. Run `tools/render-diagrams.sh` to refresh the SVG in `images/`. It needs Chrome or Chromium.

## Style

- Spaces, not tabs. A final newline.
- Plain words in guides. Lead each section with its point.
- Say where every number comes from.
