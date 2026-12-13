# Nora-node

Nora-node is the agent that runs on each node server. It controls Xray and talks to the Nora panel over mutually authenticated gRPC.

## Install

The node connects to the panel with the certificate and token flow in the panel. Run this on the node server:

```bash
curl -sL https://raw.githubusercontent.com/TacTic-A/Nora/master/scripts/nora/nora-node-binary.sh | sudo bash -s -- install
```

The installer creates a systemd service and downloads the release for the server's architecture.

- Dev channel: `curl -sL https://raw.githubusercontent.com/TacTic-A/Nora/dev/scripts/nora/nora-node-binary.sh | sudo bash -s -- install --dev`
- Second node on the same server: add `--name nora-node2` to the install command.
- Commands: `nora-node help`

## Build

CI builds binaries for every push to `dev`, every pull request, and every published release. Release assets cover Linux (`386`, `amd64`, `arm64`, `armv5`, `armv6`, `armv7`, `s390x`) and Windows `amd64`.

To build and test locally:

```bash
go run ./tools/build
go run ./tools/smoke
go test ./...
```


## Node-initiated management

Use **Management connection** in the master panel to select the node-to-master direction and its optional proxy. On an existing connection, the master can enroll the node automatically.

For a node with no incoming management access, run `nora-node --control-certificate` using the service's data directory. Register the public certificate in the panel, download the bootstrap, and protect the bootstrap file with mode `0600`. Set `NORA_CONTROL_BOOTSTRAP` to its path and set `NORA_CONTROL_REVERSE_ONLY=true` to disable the local management listener. The regular gRPC certificate files are required in both modes. See the [master setup guide](https://github.com/TacTic-A/Nora/blob/dev/docs/node-control-transport.md).
