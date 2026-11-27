//go:build linux

/*
Copyright 2026 Deutsche Telekom AG.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"

	"github.com/telekom/multi-networkpolicy-nftables/pkg/controllers"
	"github.com/telekom/multi-networkpolicy-nftables/pkg/tcflower"
	corev1 "k8s.io/api/core/v1"
)

// The tc flower backend programs the Linux kernel's tc, so pkg/tcflower only
// exists on Linux. These are the controller's calls into it; tc_other.go has
// their counterparts for the non-Linux build of this package.

func tcCheckEnforceable(hostPrefix string, cfg controllers.CommonRuleConfig, netnsPath string, iface controllers.InterfaceInfo) error {
	return tcflower.CheckEnforceable(hostPrefix, cfg, netnsPath, iface)
}

func tcFallbackReason(err error) string { return tcflower.FallbackReason(err) }

func tcCountFallback(reason string) { tcflower.IncBackendFallback(reason) }

func tcApply(ctx context.Context, deps controllers.PolicyDeps, cfg controllers.CommonRuleConfig, policyMap controllers.PolicyMap, pod *corev1.Pod, podInfo *controllers.PodInfo, hostPrefix string) error {
	return tcflower.Apply(ctx, deps, cfg, policyMap, pod, podInfo, hostPrefix)
}

func tcFlushStale(hostPrefix string, keep []controllers.InterfaceInfo) error {
	return tcflower.FlushStale(hostPrefix, keep)
}
