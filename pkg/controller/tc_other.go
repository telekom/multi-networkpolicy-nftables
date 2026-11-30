//go:build !linux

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
	"fmt"
	"runtime"

	"github.com/telekom/multi-networkpolicy-nftables/pkg/controllers"
	corev1 "k8s.io/api/core/v1"
)

// The tc flower backend is Linux-only (see tc_linux.go). Elsewhere no
// interface is ever enforceable with tc, so everything stays on nftables.

var errTCUnsupported = fmt.Errorf("the tc flower backend is not supported on %s", runtime.GOOS)

func tcCheckEnforceable(string, controllers.CommonRuleConfig, string, controllers.InterfaceInfo) error {
	return errTCUnsupported
}

func tcFallbackReason(error) string { return "unsupported" }

func tcCountFallback(string) {}

func tcApply(context.Context, controllers.PolicyDeps, controllers.CommonRuleConfig, controllers.PolicyMap, *corev1.Pod, *controllers.PodInfo, string) error {
	return errTCUnsupported
}

func tcFlushStale(string, []controllers.InterfaceInfo) error { return errTCUnsupported }
