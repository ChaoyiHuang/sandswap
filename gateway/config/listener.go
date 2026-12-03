// Copyright 2026 Chaoyi Huang. All rights reserved.
//
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE file at the root of this repository.
//
// As of the Change Date specified in that file, in accordance with
// the Business Source License, this software will be governed by
// the Apache License, Version 2.0.

package config

import (
	"net"
	"strings"
)

// AgentListenerPlaintextNonLoopback reports whether the agent listener is
// reachable from beyond the loopback interface over plaintext HTTP (no
// agent.tls_cert configured). The startup guard uses it to warn when the ops
// bearer is enabled there: a static bearer observed on a plaintext network
// path can be replayed by anyone who can see the traffic, so the deployment
// must either terminate TLS (agent.tls_cert/tls_key) or restrict the
// listener's network.
func (c GatewayConfig) AgentListenerPlaintextNonLoopback() bool {
	if c.Agent.TLSCert != "" {
		return false
	}
	return !listenerAddrLoopback(c.Agent.Addr)
}

// listenerAddrLoopback reports whether addr binds only the loopback
// interface. An empty or wildcard host ("", ":3000", "0.0.0.0:3000", "[::]:3000")
// is NOT loopback: it accepts connections from every interface.
func listenerAddrLoopback(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
