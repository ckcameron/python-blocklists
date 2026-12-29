# python-blocklists

![python-blocklists](blocklists.png)

![Python](https://img.shields.io/badge/Python-3.11%2B-2878b7?style=flat-square)
![Linux](https://img.shields.io/badge/Linux-TC%20eBPF-168b83?style=flat-square)
![License](https://img.shields.io/badge/license-GPL--3.0--only-8435be?style=flat-square)

Compile mixed threat feeds into exact IPv4, IPv6, and domain blocklists, then
generate standalone installers for ipset/iptables, TCP Wrappers, Unbound,
dnscrypt-proxy, and TC eBPF. Generation is unprivileged and **never installs
blocks on the host**.

**On this page:** [Quick start](#quick-start) · [How it works](#how-it-works) ·
[Documentation and wiki](#documentation-and-wiki) · [Deployment](#deployment) ·
[Development](#development) · [License](#license)

## Quick start

Python **3.11+** is required. Start with the included offline example:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python blocklists examples/mixed-feed.txt --no-dns --optimizer python -o generated
python -m json.tool generated/report.json
```

For live feeds, install FireHOL `iprange` and run:

```sh
python blocklists ./feeds --output-dir generated
# Or select the curated URLs in default_sources.py:
python blocklists --default_lists --output-dir generated
```

The default run starts forward DNS lookups while parsing feeds and finishes DNS
enrichment before iprange optimization. There is no default total DNS query
limit. `--no-dns` disables DNS, but does not stop downloads from URL
inputs. Live feed availability and access requirements depend on their providers.
The terminal displays stage spinners, current work, completion counts, and elapsed
time; redirected stderr uses plain progress. Use `--progress plain` or
`--progress off` to select the display explicitly.

## How it works

```mermaid
flowchart LR
    F["Local / HTTP(S) feeds"] --> P["Parse and normalize"]
    A["Allowlist files"] --> X["Exclude and compact"]
    P --> X
    X --> D["Optional forward DNS (A / AAAA)"]
    D --> Y["Final exclusions"]
    Y --> C["Exact compact CIDRs"]
    C --> O["iprange optimization + coverage check"]
    C --> B["Staged outputs"]
    O --> B
    B --> R["Lists, report and standalone installers"]
    R -. "operator review + privileged apply" .-> H["ipset / iptables, resolvers, TC eBPF"]
    classDef data fill:#173b55,color:#fff,stroke:#3b9cce
    classDef stage fill:#164b48,color:#fff,stroke:#36b6a3
    classDef apply fill:#502f73,color:#fff,stroke:#b382eb
    class F,A,R data
    class P,X,D,Y,C,O,B stage
    class H apply
```

An optional background executor begins eligible forward DNS lookups during feed
parsing when no explicit query budget is supplied. After both paths finish, the
compiler subtracts exclusions again. The optimizer may change prefix layout but
must preserve exact address coverage. Only the operator runs generated installers;
the compiler never touches live firewall state.

## Documentation and wiki

The [GitHub wiki](https://github.com/ckcameron/python-blocklists/wiki) is the published
manual. The version-controlled [manual source](docs/wiki/Home.md) is reviewed with
changes to code; [the CLI man page](man/blocklists.1) is available in the repository.

| Topic | Published wiki | Version-controlled page |
| --- | --- | --- |
| Getting started | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/Getting-Started) | [Source](docs/wiki/Getting-Started.md) |
| Inputs and formats | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/Input-Formats) | [Source](docs/wiki/Input-Formats.md) |
| CLI reference | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/CLI-Reference) | [Source](docs/wiki/CLI-Reference.md) |
| DNS and exclusions | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/DNS-and-Exclusions) | [Source](docs/wiki/DNS-and-Exclusions.md) |
| Progress and reports | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/Progress-and-Reports) | [Source](docs/wiki/Progress-and-Reports.md) |
| Output bundle | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/Outputs) | [Source](docs/wiki/Outputs.md) |
| Deployment | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/Deployment) | [Source](docs/wiki/Deployment.md) |
| eBPF monitoring and enforcement | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/eBPF) | [Source](docs/wiki/eBPF.md) |
| Troubleshooting and recovery | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/Troubleshooting) | [Source](docs/wiki/Troubleshooting.md) |
| Development and testing | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/Development) | [Source](docs/wiki/Development.md) |
| References and license | [Wiki](https://github.com/ckcameron/python-blocklists/wiki/References) | [Source](docs/wiki/References.md) |

## Deployment

Inspect the generated bundle before applying it. Apply only the layers you use:

```sh
sudo sh generated/apply-firewall.sh
sudo python3 generated/apply-wrappers.py
sudo python3 generated/apply-unbound.py --config /etc/unbound/unbound.conf
sudo python3 generated/apply-dnscrypt.py --config /etc/dnscrypt-proxy/dnscrypt-proxy.toml
sudo python3 generated/apply-ebpf.py install
```

The [deployment guide](docs/wiki/Deployment.md) covers dependencies, backups,
updates, and removal. The [eBPF guide](docs/wiki/eBPF.md) covers kernel/tooling
requirements, bpffs, interfaces, namespaces, monitoring, and recovery.
Generation and these installers do not install packages or reboot-persistence
services. Never run the privileged integration suite on a production host.

DNS-derived IP blocks can affect unrelated services on shared addresses. DNS
enrichment skips reverse lookups and local-network records. TCP Wrappers protects
libwrap-aware services. eBPF protects covered TC paths independently of iptables;
it cannot stop a privileged administrator from changing policy or reveal inner
destinations hidden by an encrypted tunnel.

## Development

```sh
python -m unittest discover -s tests -v
```

See the [developer guide](docs/wiki/Development.md) for the source map, data flow,
map ABI, integration tests, and wiki publication workflow.

## License

Copyright 2025–2026 CK Cameron (chase@ckcameron.net). **GPL-3.0-only**;
see [LICENSE.md](LICENSE.md).

**This software is provided WITHOUT ANY WARRANTY, including the implied
warranties of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.**
