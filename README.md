<h1 align="center">Nora Node</h1>

<p align="center">
  Remote edge agent for <a href="https://github.com/TacTic-A/Nora">Nora Panel</a> — manages Xray-core and VPN runtimes over mutually authenticated gRPC.
</p>

<p align="center">
  <a href="https://github.com/TacTic-A/Nora-node/actions/workflows/build-dev.yml"><img src="https://img.shields.io/github/actions/workflow/status/TacTic-A/Nora-node/build-dev.yml?branch=dev&label=build&style=flat-square" alt="Build status"></a>
  <a href="https://github.com/TacTic-A/Nora-node/actions/workflows/binary-build.yml"><img src="https://img.shields.io/github/actions/workflow/status/TacTic-A/Nora-node/binary-build.yml?branch=dev&label=binary%20build&style=flat-square" alt="Binary Build status"></a>
  <a href="https://github.com/TacTic-A/Nora-node/releases/latest"><img src="https://img.shields.io/github/v/release/TacTic-A/Nora-node?style=flat-square" alt="Latest Release"></a>
</p>

## Installation

Run the installer on each node server:

```bash
# Latest stable release
curl -sL https://raw.githubusercontent.com/TacTic-A/Nora/master/scripts/nora/nora-node-binary.sh | sudo bash -s -- install

# Latest development build
curl -sL https://raw.githubusercontent.com/TacTic-A/Nora/dev/scripts/nora/nora-node-binary.sh | sudo bash -s -- install --dev

# Specific release tag
curl -sL https://raw.githubusercontent.com/TacTic-A/Nora/master/scripts/nora/nora-node-binary.sh | sudo bash -s -- install --version v1.1.0
```

- **Second node on the same server**: add `--name nora-node2` to the install command.
- **Service management**: `nora-node up`, `nora-node down`, `nora-node restart`, `nora-node status`, `nora-node logs`, `nora-node update`, `nora-node help`.

The installer creates a `systemd` service and downloads the release binary matching the server architecture.

## Node-Initiated Management

Use **Management connection** in the Nora dashboard to select the node-to-master direction and its optional HTTP/SOCKS5 proxy. On an existing connection, the panel can enroll the node automatically.

For a node without incoming management access:

1. Generate the control certificate with `nora-node --control-certificate` using the service's data directory.
2. Register the public certificate in the panel and download the bootstrap file.
3. Protect the bootstrap file with mode `0600` and set `NORA_CONTROL_BOOTSTRAP` to its path.
4. Set `NORA_CONTROL_REVERSE_ONLY=true` to disable the local management listener.

The regular gRPC certificate files remain required in both modes. See the [node control transport guide](https://github.com/TacTic-A/Nora/blob/master/docs/node-control-transport.md) ([فارسی](https://github.com/TacTic-A/Nora/blob/master/docs/node-control-transport.fa.md)).

## Build & Test

CI builds binaries on every push to `dev`, every `v*` tag, and every published release for Linux (`amd64`, `arm64`, `armv7`) and Windows (`amd64`).

To build and test locally:

```bash
go run ./tools/build
go run ./tools/smoke
go test ./...
```
