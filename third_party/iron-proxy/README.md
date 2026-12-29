# iron-proxy

`compile` downloads [iron-proxy](https://github.com/paradigmxyz/iron-proxy) at commit `a6e4d22930bbc34ebde7d9755f7185540e04cfe1`, checks its SHA-256 and applies `iron.patch`.

iron-proxy is Copyright 2025 The iron-proxy Authors and is licensed under the Apache License 2.0. The full text is in `LICENSE` beside this file. That commit has no NOTICE file.

`iron.patch` changes `internal/mcp/intercept.go` and `internal/proxy/proxy.go`, and adds `internal/proxy/broker.go` and `internal/proxy/reply.go`. The iron-proxy authors did not write or review these changes.
