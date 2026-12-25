# Vendored Bitol standard files

These files are test fixtures. They are copied unchanged from the Bitol project and are never read at runtime.

| Directory | Source repository | Pinned commit | Licence |
|---|---|---|---|
| `odcs/` | https://github.com/bitol-io/open-data-contract-standard | `d0a71fdc6da6731b0418ed24abd187aaffb99057` | Apache License 2.0 (`odcs/LICENSE`) |
| `odps/` | https://github.com/bitol-io/open-data-product-standard | `e2e8acc7fe21bb3e743ceb1fbefde0f0c506a13e` | Apache License 2.0 (`odps/LICENSE`) |

- `odcs/schema/odcs-json-schema-v3.2.0.json` and `odcs-json-schema-v3.1.0.json` are the JSON schemas of the two accepted contract versions.
- `odps/schema/odps-json-schema-v1.1.0.json` and `odps-json-schema-v1.0.0.json` are the JSON schemas of the two accepted product versions.
- `odcs/examples/` holds the official example contracts (`docs/examples/**/*.odcs.yaml`) and `odps/examples/` the official example products (`docs/examples/*.odps.yaml`) of the pinned commits.
- `SHA256SUMS` pins every file. A test fails when a file changes without the sum being updated on purpose.

The copyright of these files belongs to the Bitol project and its contributors, as stated in the licence files.
