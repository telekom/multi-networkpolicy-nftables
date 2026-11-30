// Copyright (c) 2021 Multus Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package server is the package that contains server functions.
package server

const (
	// FilterTableName is the daemon-owned nftables table name for filter rules.
	// A daemon-specific prefix prevents collisions with other programs sharing
	// the pod network namespace.
	FilterTableName = "multi-networkpolicy-filter"
	// NatTableName is the daemon-owned nftables table name for NAT rules.
	NatTableName = "multi-networkpolicy-nat"

	legacyFilterTableName = "filter"
	legacyNatTableName    = "nat"

	ingressChain = "multi-ingress"
	egressChain  = "multi-egress"

	// PortsChainSuffix is the suffix for the ports chains
	portsChainSuffix = "ports"

	// peersChainSuffix is the suffix for the peers chains
	peersChainSuffix = "peers"

	//
	peerIPBlockExceptPrefix = "peer_ipblock_except"
	peerIPBlockPrefix       = "peer_ipblock"
	ipBlockChainSuffix      = "ipblock"

	// protoIPv4 is the user-readable name for IPv4 sets and chains in nftables
	protoIPv4 = "ipv4"
	// protoIPv6 is the user-readable name for IPv6 sets and chains in nftables
	protoIPv6 = "ipv6"

	allowConntrackRuleName = "allow-conntracked"

	// forwardIngressChain and forwardEgressChain are the base chains on the
	// forward hook that exist while forward filtering is enabled.
	forwardIngressChain = "forward-ingress"
	forwardEgressChain  = "forward-egress"

	// forwardIngressInterfaceFilterComment/forwardEgressInterfaceFilterComment
	// identify the jump rule in each of them.
	forwardIngressInterfaceFilterComment = "forward-ingress-interface-filter"
	forwardEgressInterfaceFilterComment  = "forward-egress-interface-filter"

	common                   = "common"
	destinationAddressSuffix = "daddrs"
	sourceAddressSuffix      = "saddrs"
	podInterfacesName        = "pod_interfaces"
	// PolicyNetworkAnnotation declares which secondary networks a policy targets.
	PolicyNetworkAnnotation = "k8s.v1.cni.cncf.io/policy-for"

	// Marks for rules
	peerRuleMark  = uint32(0x20000)
	portRuleMark  = uint32(0x10000)
	matchRuleMark = uint32(0x30000)
	// Masks
	zeroRuleMark = uint32(0x0)
	fullRuleMark = uint32(0xffffffff)
)
