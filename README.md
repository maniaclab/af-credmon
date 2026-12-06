# af-credmon v0.1.2

[![Actions Status][actions-badge]][actions-link]
[![Documentation Status][rtd-badge]][rtd-link]

[![PyPI version][pypi-version]][pypi-link]
[![PyPI platforms][pypi-platforms]][pypi-link]

[![GitHub Discussion][github-discussions-badge]][github-discussions-link]

[![Coverage][coverage-badge]][coverage-link]

<!-- --8<-- [start:intro] -->

An HTCondor credential monitor (credmon) that places a user's AF MCP broker-held
credentials -- x509/VOMS proxy, CERN Kerberos ticket, ServiceX access token --
on worker nodes, without the job submitter (human or LLM agent) ever handling
them.

It is the access-point half of the
[af-mcp-platform](https://github.com/maniaclab/af-mcp-platform) HTCondor credmon
integration; see that repository's `docs/credmon.md` for the broker side. In
short:

1. The broker stores a per-user, per-kind **top token** in credd as
   `<creddir>/<user>/af_<kind>.top`.
2. af-credmon presents it to the broker's `POST /v1/credentials/<kind>/redeem`
   and writes the credential to `<creddir>/<user>/af_<kind>.use`, renewing it
   before it expires.
3. A job with `use_oauth_services = af_krb5, af_x509` gets
   `$_CONDOR_CREDS/af_krb5.use` (a krb5 ccache) and `$_CONDOR_CREDS/af_x509.use`
   (a VOMS proxy PEM) on the worker node, refreshed by HTCondor every
   `SEC_CREDENTIAL_REFRESH` (default 300s).

<!-- --8<-- [end:intro] -->

<!-- --8<-- [start:installation] -->

## Installing on the access point

af-credmon runs as root on the access point (the schedd host), next to credd.
Install it as a pixi environment:

```bash
git clone https://github.com/maniaclab/af-credmon /opt/af-credmon
cd /opt/af-credmon && git checkout v0.1.2 && pixi install
# -> /opt/af-credmon/.pixi/envs/default/bin/af-credmon
```

or into any Python 3.11+ environment that has the HTCondor Python bindings:

```bash
pip install af-credmon
```

<!-- --8<-- [end:installation] -->

<!-- --8<-- [start:usage] -->

## HTCondor configuration

The access point needs credd, an OAuth credential directory, and the identity
the broker stores with listed as a credential super-user:

```
DAEMON_LIST = $(DAEMON_LIST) CREDD CREDMON_OAUTH
SEC_CREDENTIAL_DIRECTORY_OAUTH = /var/lib/condor/oauth_credentials
CRED_SUPER_USERS = <identity of the broker's htcondor-api token>

CREDMON_OAUTH = /opt/af-credmon/.pixi/envs/default/bin/af-credmon
CREDMON_OAUTH_ARGS = --broker-url https://mcp.example.org --log-file $(LOG)/AfCredmonLog
```

credd creates each user's subdirectory with condor privileges, so the credential
directory must be group-writable by condor, as HTCondor's RPMs create it:

```bash
install -d -m 2770 -o root -g condor /var/lib/condor/oauth_credentials
```

condor_master also needs the condor user to reach the af-credmon executable: an
install under a private home directory fails with
`Cannot execute (errno=13, Permission denied)` in the MasterLog.

The broker stores each top token on the user's behalf, the equivalent of
`condor_store_cred add-oauth -s af_<kind> -u <user>@<UID_DOMAIN> -i <file>`;
credd accepts that only from a `CRED_SUPER_USERS` identity.

This is **primary mode** (the default): af-credmon is the credmon credd talks
to. It owns `<creddir>/pid` (credd sends SIGHUP after every store, which
triggers an immediate rescan), touches `CREDMON_COMPLETE` after each scan, and
sends condor_master its ready message after the first one.

### Submit hosts without a local credd

Login nodes that submit to the access point's schedd (via `SCHEDD_HOST`) also
need to know where credd is:

```
CREDD_HOST = <access point hostname>
```

`condor_submit` checks `use_oauth_services` credentials against credd before
submitting, and in HTCondor 25.0 that check uses the default credd lookup
(`CREDD_HOST`, otherwise the local host) rather than the credd the schedd
advertises. Without it, submits from those hosts fail with
`CRED: locate(credd) failed!`.

### Next to an existing credmon

If the access point already runs `condor_credmon_oauth` (for SciTokens, an
OAuth2 provider, ...), it keeps owning `CREDMON_OAUTH`, the `pid` file and
`CREDMON_COMPLETE`. Run af-credmon as a separate daemon in **alongside mode**,
which only polls:

```
DAEMON_LIST = $(DAEMON_LIST) AF_CREDMON
AF_CREDMON = /opt/af-credmon/.pixi/envs/default/bin/af-credmon
AF_CREDMON_ARGS = --mode alongside --broker-url https://mcp.example.org --log-file $(LOG)/AfCredmonLog
```

The existing credmons never touch `af_*` files, with one exception: if the Vault
credmon is enabled with its default `VAULT_CREDMON_PROVIDER_NAMES = *`, it
claims every unclaimed `.top` file. Set an explicit list instead.

## Options

| Option              | Default                                     | Meaning                                                                                      |
| ------------------- | ------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `--broker-url`      | (required)                                  | AF MCP broker base URL                                                                       |
| `--cred-dir`        | HTCondor's `SEC_CREDENTIAL_DIRECTORY_OAUTH` | credd's OAuth credential directory                                                           |
| `--prefix`          | `af_`                                       | credd service-name prefix; must match the broker's `CREDMON_SERVICE_PREFIX`                  |
| `--mode`            | `primary`                                   | `primary` or `alongside` (see above)                                                         |
| `--interval`        | `60`                                        | seconds between scans                                                                        |
| `--min-remaining`   | `600`                                       | renew a `.use` before it has less than this left; never write one with less                  |
| `--max-retry-delay` | `3600`                                      | longest wait, in seconds, before an unchanged `.top` that failed is sent to the broker again |
| `--log-file`        | stderr                                      | log destination; condor_master does not capture a daemon's stderr                            |
| `--log-level`       | `INFO`                                      | Python logging level                                                                         |

## What a scan does

For every `<creddir>/<user>/<prefix><kind>.top` (kinds `x509`, `krb5`,
`servicex`):

- **redeem** the top token when the `.use` file is missing, not yet issued since
  startup, in the last third of its lifetime, or within `--min-remaining` of its
  expiry, and write the `.use` atomically (temp file, mode 0400, rename);
- **remove** the `.use` when the broker answers 404 (the identity is no longer
  linked), and any `af_*.use` whose `.top` credd has deleted;
- **remove** the `.use` without calling the broker when the top token's `exp`
  claim has passed (read locally without verifying the signature; the broker
  still verifies every token it is sent), and leave that credential alone until
  credd rewrites the `.top`;
- **keep** the existing `.use` on any other failure (broker outage, a top token
  the broker refuses, a renewed credential that expires within
  `--min-remaining`) so running jobs never lose a still-valid credential --
  unless its credential has itself expired, in which case it is removed.

After a failure, the same `.top` is sent to the broker again after 60 s, then
after twice as long per further failure, up to `--max-retry-delay`; each attempt
logs one line, the scans in between none. A `.top` that credd has rewritten (a
new mtime) is tried on the next scan, which credd's SIGHUP after every store
starts at once.

The broker renews a credential it holds before releasing it when less than 900 s
of it is left, so the redeem made `--min-remaining` (600 s by default) before
expiry gets a fresh credential. With `--min-remaining` at 900 or more, a renewal
can come back too short; the existing `.use` is then kept, and the broker is
asked again after the backoff.

Files without the prefix belong to other credmons and are never touched. Nothing
besides `.use` files (and, in primary mode, `pid` and `CREDMON_COMPLETE`) is
written to the credential directory.

## Keeping credentials out of job output

HTCondor does not redact job stdout/stderr, and tools that read job output back
(including LLM agents through condor-mcp) see it verbatim. Job scripts should
reference the credentials by path only:

```bash
export KRB5CCNAME="FILE:${_CONDOR_CREDS}/af_krb5.use"
export X509_USER_PROXY="${_CONDOR_CREDS}/af_x509.use"
```

and never `cat`, `base64` or `echo` them. Keep `SEC_DEBUG_PRINT_KEYS` off on the
access point; it writes credentials into the ShadowLog.

<!-- --8<-- [end:usage] -->

## Development

```bash
pixi run -e dev pytest     # unit + integration tests
pixi run -e dev typecheck  # mypy
pixi run lint              # pre-commit hooks
```

To release, bump the version, commit and tag in one step, then push:

```bash
pixi run -e dev tbump 0.1.2
```

<!-- prettier-ignore-start -->
[actions-badge]:            https://github.com/maniaclab/af-credmon/actions/workflows/ci.yml/badge.svg
[actions-link]:             https://github.com/maniaclab/af-credmon/actions
[github-discussions-badge]: https://img.shields.io/static/v1?label=Discussions&message=Ask&color=blue&logo=github
[github-discussions-link]:  https://github.com/maniaclab/af-credmon/discussions
[pypi-link]:                https://pypi.org/project/af-credmon/
[pypi-platforms]:           https://img.shields.io/pypi/pyversions/af-credmon
[pypi-version]:             https://img.shields.io/pypi/v/af-credmon
[rtd-badge]:                https://readthedocs.org/projects/af-credmon/badge/?version=latest
[rtd-link]:                 https://af-credmon.readthedocs.io/en/latest/?badge=latest
[coverage-badge]:           https://codecov.io/github/maniaclab/af-credmon/branch/main/graph/badge.svg
[coverage-link]:            https://codecov.io/github/maniaclab/af-credmon
<!-- prettier-ignore-end -->
