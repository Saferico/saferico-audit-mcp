# Contributing to saferico-audit-mcp

Thanks for looking. This is a small server with a strict contract, so the rules are short.

## Run it

```bash
npm install
npm test          # 117 tests, about 3 seconds
npm run bench     # the 15-contract corpus; rewrites bench/results.json
node bin/server.mjs scan examples/vault
```

The loop tests run against a stand-in engine so the suite works offline. `test/scan.integration.test.mjs` needs the network once, to fetch the engine, and skips itself when it cannot.

## What a good change looks like

- **One change per pull request.** A tool, a fix or a doc, not three of them.
- **A test that fails without the change.** For a tool, that means a test for its argument schema and one for its output shape. An unknown argument must stay an error, not a silent default.
- **No new runtime dependency** without saying why in the pull request. The engine is the only one today, and that is on purpose.
- **The output keeps saying what it cannot do.** Every report this server writes says it is an automated pass and not an audit. Do not soften that sentence.
- **Re-measure what you change.** If you touch a number this README states (test count, scan time, benchmark recall, code size), measure it again and update the README in the same pull request.

## Language

Code, comments, commit messages, docs and issues: English. The README exists in Arabic, Simplified Chinese and Spanish; if you change a fact in one, change it in all four, and keep the numbers identical.

## Reporting a bug

Open an issue with the tool you called, the arguments, the output you got and the output you expected. If it involves a contract, include the smallest source that reproduces it. Do not paste a private contract you are not allowed to share; a shape that reproduces the problem is enough.

## Security

If you find a way to make the server do something it should not, open an issue that describes the impact without a working exploit, and a private channel will be arranged.

## Licence

By contributing you agree your work is MIT licensed, the same as this repository.
