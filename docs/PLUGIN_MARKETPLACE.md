# MYRIAD Plugin Marketplace

Local-first plugin discovery, publishing, validation and installation. The
marketplace is plain files under a local directory — no hosted service, no
account, no network access, no paid AI and no Docker required.

Default root: `data/marketplace` (override with `MYRIAD_MARKETPLACE_DIR`).

```
<catalog root>/catalog/<name>/<version>/          published entries (read-only copies)
    plugin.json            plugin manifest (see below)
    <entrypoint>.py        plugin code (contract: run(context) -> dict)
    marketplace.json       marketplace metadata + SHA-256 checksum + version compatibility
<catalog root>/installed/<name>-<version>/        installed copies
    plugin.json, <entrypoint>.py, ...
    installation.json      install record (checksum, granted permissions, timestamp)
```

## What a plugin is

A plugin is a directory with `plugin.json` and a Python entrypoint exposing
`run(context: dict) -> dict`. It runs in **isolation** (subprocess, timeout,
restricted environment, working directory = plugin directory) and receives only
redacted investigation context on stdin. Manifest fields:

| Field | Meaning |
|---|---|
| `name` | lowercase id, `^[a-z0-9][a-z0-9._-]{1,63}$` |
| `version` | semver-like (`1.2.0`) |
| `description`, `author`, `license`, `tags` | discovery metadata (`author`/`license` recommended) |
| `targets` | investigation types the plugin works with (`api`, `website`, `agent`, …) |
| `inputs`, `outputs` | declared data shapes |
| `permissions` | subset of the allowlist below; all must be granted explicitly |
| `entrypoint` | plain `<name>.py` in the plugin directory (no paths) |
| `input_schema`, `output_schema` | JSON-schema-like descriptions |
| `myriad_compat` (optional) | version constraint for MYRIAD itself, e.g. `">=2.0.0,<4.0.0"` (set at publish time; default `>=2.0.0,<4.0.0`) |

Permission allowlist: `read:supplied-evidence`, `network:target-host`,
`browser:chromium`, `filesystem:read-target`, `network:git-clone`, `store:read`,
`net:sandbox`. Any other permission is rejected at validation.

## Safety model

- **Publishing copies files only.** Nothing from the plugin is imported or run.
- **Validation** checks the manifest, entrypoint, file types (`.py .json .md .txt
  .toml .yaml .yml .cfg`), rejects symlinks and path traversal, enforces a size
  limit (2 MB / 200 files) and records a SHA-256 checksum over the files.
- **Installing** verifies the manifest, the catalog checksum, version
  compatibility with this MYRIAD build, and that every declared permission was
  granted with `allow_permissions`. It then copies the files and re-verifies the
  checksum; a mismatch rolls the install back. **No plugin code runs at install.**
- **Uninstalling** removes only directories inside the installed root.
- **Running** re-verifies the installed checksum and permissions, then executes
  through `plugins.run_plugin` (subprocess isolation + timeout). A modified
  installed file is refused.
- Third-party plugin code is **never** executed in the browser, and never
  executed by MYRIAD without explicit permission grants.

## Version compatibility

`check_compatibility` evaluates the entry's `myriad_compat` constraint against
the running MYRIAD `__version__`. Supported syntax: comma-separated `>=`, `>`,
`<=`, `<`, `==`, `^x.y.z` (same major), `~x.y.z` (same minor), or an exact
version. Incompatible entries remain visible in discovery (flagged
`compatible: false`) and are refused at install.

## Example plugin

`backend/plugins/example-compat-report/` is the reference marketplace plugin: a
read-only compatibility **evidence summary** (operation counts, schema/auth/error
coverage, gaps). It never scores or claims compatibility. The older
`backend/plugins/example-har-tools/` is also publishable (it has no
`author`/`license`, which produces recommendations, not errors).

```bash
cd backend && source .venv/bin/activate

# validate (no execution)
python -m myriad_engine.cli marketplace validate plugins/example-compat-report

# publish a copy to the local catalog
python -m myriad_engine.cli marketplace publish plugins/example-compat-report --author "Your Name" --tags example

# discover
python -m myriad_engine.cli marketplace search compat

# install — all declared permissions must be granted explicitly
python -m myriad_engine.cli marketplace install example-compat-report --allow read:supplied-evidence

# inspect installed copies (checksum_ok tells you if files changed)
python -m myriad_engine.cli marketplace list

# run isolated (needs an investigation id and the granted permissions)
python -m myriad_engine.cli marketplace run example-compat-report <inv_id> --allow read:supplied-evidence

# remove
python -m myriad_engine.cli marketplace remove example-compat-report
```

HTTP routes: `GET /marketplace`, `GET /marketplace/search`,
`GET /marketplace/installed`, `POST /marketplace/publish`,
`POST /marketplace/install`, `POST /marketplace/validate`,
`POST /marketplace/run`, `DELETE /marketplace/{name}`.

MCP tools: `myriad_marketplace_search`, `myriad_marketplace_validate`,
`myriad_marketplace_publish`, `myriad_marketplace_install`,
`myriad_marketplace_uninstall`, `myriad_marketplace_list_installed`.

Web UI: **Plugins** tab → Marketplace card (search, publish, validate, install,
remove, list installed).

## Contributing a plugin

1. Copy `backend/plugins/example-compat-report/` to a new directory.
2. Choose a unique lowercase `name`, a semver `version` and write a clear
   `description`. Set `author` and `license` (MIT recommended).
3. Declare only the permissions you actually need — prefer
   `read:supplied-evidence`; avoid `store:read` and network permissions unless
   essential.
4. Implement `run(context: dict) -> dict` using the standard library only.
   Never embed credentials; never claim compatibility you did not verify; label
   conclusions Observed / Inferred / Hypothesized / Unverified.
5. Validate locally: `python -m myriad_engine.cli marketplace validate <dir>`.
6. Publish locally with `marketplace publish` and test install/run with explicit
   permission grants.
7. Plugin output is JSON-serialisable data; it is returned to the caller as-is
   and is not executed as code.

## Limits

- The catalog is local to your machine/workspace; there is no remote registry.
- Plugins are trusted code once granted permissions: the isolation is process
  isolation with a timeout and restricted environment, not a security sandbox
  against a malicious local plugin.
- Signature/provenance of third-party plugins is not implemented; checksums
  detect modification after publish/install only.
