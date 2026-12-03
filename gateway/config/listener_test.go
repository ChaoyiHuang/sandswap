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

import "testing"

func TestAgentListenerPlaintextNonLoopback(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr string
		cert string
		want bool
	}{
		{"loopback v4", "127.0.0.1:3000", "", false},
		{"loopback localhost", "localhost:3000", "", false},
		{"loopback v6", "[::1]:3000", "", false},
		{"wildcard v4", "0.0.0.0:3000", "", true},
		{"wildcard v6", "[::]:3000", "", true},
		{"wildcard port only", ":3000", "", true},
		{"routable v4", "10.1.2.3:3000", "", true},
		{"routable hostname", "gw.example.com:3000", "", true},
		{"loopback with TLS", "127.0.0.1:3000", "/etc/sandswap/certs/agent.crt", false},
		{"wildcard with TLS", "0.0.0.0:3000", "/etc/sandswap/certs/agent.crt", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Defaults()
			c.Agent.Addr = tc.addr
			c.Agent.TLSCert = tc.cert
			if got := c.AgentListenerPlaintextNonLoopback(); got != tc.want {
				t.Fatalf("addr=%q cert=%q: got %v, want %v", tc.addr, tc.cert, got, tc.want)
			}
		})
	}
}
