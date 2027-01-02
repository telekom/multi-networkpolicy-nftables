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

package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	nftables "github.com/google/nftables"
	"github.com/google/nftables/expr"
	multiv1beta1 "github.com/k8snetworkplumbingwg/multi-networkpolicy/pkg/apis/k8s.cni.cncf.io/v1beta1"
	"github.com/telekom/multi-networkpolicy-nftables/pkg/controllers"
	"github.com/telekom/multi-networkpolicy-nftables/pkg/nftest"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func rebuildTestPod() (*corev1.Pod, *controllers.PodInfo) {
	pod := NewFakePodWithNetAnnotation("testns1", "testpod1", "policy-net-1,policy-net-2", "", nil)
	return pod, &controllers.PodInfo{Name: pod.Name, Namespace: pod.Namespace, Interfaces: []controllers.InterfaceInfo{
		{NetattachName: "testns1/policy-net-1", InterfaceName: "net1", InterfaceType: "macvlan", IPs: []netip.Addr{netip.MustParseAddr("10.1.1.1")}},
		{NetattachName: "testns1/policy-net-2", InterfaceName: "net2", InterfaceType: "macvlan", IPs: []netip.Addr{netip.MustParseAddr("10.2.1.1")}},
	}}
}

// ingressPolicy allows TCP to each of the given ports, one entry per port.
func ingressPolicy(name, networks string, ports ...intstr.IntOrString) *multiv1beta1.MultiNetworkPolicy {
	policy := &multiv1beta1.MultiNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "testns1", Name: name, Annotations: map[string]string{PolicyNetworkAnnotation: networks}},
		Spec:       multiv1beta1.MultiNetworkPolicySpec{PolicyTypes: []multiv1beta1.MultiPolicyType{multiv1beta1.PolicyTypeIngress}},
	}
	for i := range ports {
		policy.Spec.Ingress = append(policy.Spec.Ingress, multiv1beta1.MultiNetworkPolicyIngressRule{Ports: []multiv1beta1.MultiNetworkPolicyPort{{Port: &ports[i]}}})
	}
	return policy
}

func policyMapOf(policies ...*multiv1beta1.MultiNetworkPolicy) controllers.PolicyMap {
	m := controllers.PolicyMap{}
	for _, p := range policies {
		m[types.NamespacedName{Namespace: p.Namespace, Name: p.Name}] = p
	}
	return m
}

// TestRebuildMatchesNewPod checks that the first apply after a start gives a pod
// with kept rules the same rules, in the same order, as a new pod. The policy
// gets a second network in the meantime. Tables of other programs stay, and the
// objects of older versions go away.
func TestRebuildMatchesNewPod(t *testing.T) {
	c, newNS := nftest.OpenSystemConn(t, true, DEBUG)
	defer nftest.CleanupSystemConn(t, newNS, DEBUG)
	defer c.FlushRuleset()
	defer c.CloseLasting()
	c.FlushRuleset()
	ctx, deps, cfg := context.Background(), newTestPolicyDeps(), controllers.CommonRuleConfig{}
	pod, podInfo := rebuildTestPod()
	edited := policyMapOf(ingressPolicy("p", "policy-net-1,policy-net-2", intstr.FromInt32(80)))

	if err := ApplyPolicyRulesForPodAndFamily(ctx, deps, cfg, edited, pod, podInfo, c); err != nil {
		t.Fatalf("apply to a new pod: %v", err)
	}
	want := chainComments(t, c, ingressChain)

	c.FlushRuleset()
	other := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "other"})
	legacy := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: legacyFilterTableName})
	c.AddChain(&nftables.Chain{Name: egressChain, Table: legacy})
	if err := c.Flush(); err != nil {
		t.Fatalf("prepare tables: %v", err)
	}
	if err := ApplyPolicyRulesForPodAndFamily(ctx, deps, cfg, policyMapOf(ingressPolicy("p", "policy-net-1", intstr.FromInt32(80))), pod, podInfo, c); err != nil {
		t.Fatalf("apply before the edit: %v", err)
	}
	for range 2 {
		podInfo.Rebuild = true
		if err := ApplyPolicyRulesForPodAndFamily(ctx, deps, cfg, edited, pod, podInfo, c); err != nil {
			t.Fatalf("apply with Rebuild: %v", err)
		}
		if podInfo.Rebuild {
			t.Error("Rebuild is still set after the apply")
		}
		if got := chainComments(t, c, ingressChain); !slices.Equal(got, want) {
			t.Errorf("rules after the rebuild = %q, want %q", got, want)
		}
	}
	// A later apply changes nothing.
	if err := ApplyPolicyRulesForPodAndFamily(ctx, deps, cfg, edited, pod, podInfo, c); err != nil {
		t.Fatalf("apply after the rebuild: %v", err)
	}
	if got := chainComments(t, c, ingressChain); !slices.Equal(got, want) {
		t.Errorf("rules after the next apply = %q, want %q", got, want)
	}

	if _, err := c.ListTableOfFamily(other.Name, other.Family); err != nil {
		t.Errorf("table of another program: %v", err)
	}
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	for _, chain := range chains {
		if chain.Table.Name == legacyFilterTableName {
			t.Errorf("chain %q of an older version is still there", chain.Name)
		}
	}
}

// failingPodList is a PolicyDeps that cannot list the peers of a policy.
type failingPodList struct{ *testPolicyDeps }

func (failingPodList) ListPods(context.Context, labels.Selector) ([]*corev1.Pod, error) {
	return nil, errors.New("cannot list pods")
}

// TestOrderOfTheUpdate checks that the rules of an older version stay until the
// new tables are in place: an apply that fails before that changes nothing.
func TestOrderOfTheUpdate(t *testing.T) {
	c, newNS := nftest.OpenSystemConn(t, true, DEBUG)
	defer nftest.CleanupSystemConn(t, newNS, DEBUG)
	defer c.FlushRuleset()
	defer c.CloseLasting()
	c.FlushRuleset()

	legacy := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: legacyFilterTableName})
	input := c.AddChain(&nftables.Chain{Name: "input", Table: legacy, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter})
	ingress := c.AddChain(&nftables.Chain{Name: ingressChain, Table: legacy})
	c.AddRule(&nftables.Rule{Table: legacy, Chain: input, UserData: userDataComment(inputInterfaceFilterComment), Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictJump, Chain: ingressChain}}})
	c.AddRule(&nftables.Rule{Table: legacy, Chain: ingress, UserData: userDataComment("drop-remaining"), Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}})
	if err := c.Flush(); err != nil {
		t.Fatalf("add the rules of an older version: %v", err)
	}
	legacyRules := func() int {
		t.Helper()
		chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, chain := range chains {
			if chain.Table.Name != legacyFilterTableName {
				continue
			}
			rules, err := c.GetRules(chain.Table, chain)
			if err != nil {
				t.Fatal(err)
			}
			n += len(rules)
		}
		return n
	}

	pod, podInfo := rebuildTestPod()
	podInfo.Rebuild = true
	policy := ingressPolicy("p", "policy-net-1", intstr.FromInt32(80))
	policy.Spec.Ingress[0].From = []multiv1beta1.MultiNetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}
	deps := newTestPolicyDeps()
	apply := func(deps controllers.PolicyDeps) error {
		return ApplyPolicyRulesForPodAndFamily(context.Background(), deps, controllers.CommonRuleConfig{}, policyMapOf(policy), pod, podInfo, c)
	}

	if err := apply(failingPodList{deps}); err == nil || !strings.Contains(err.Error(), "cannot list pods") {
		t.Fatalf("ApplyPolicyRulesForPodAndFamily() error = %v, want the failed list", err)
	}
	if n := legacyRules(); n != 2 || !podInfo.Rebuild {
		t.Errorf("after the failed apply: %d rules of the older version and Rebuild = %t, want 2 and true", n, podInfo.Rebuild)
	}
}

// TestLegacyCleanupErrorKeepsNoOldRules checks that the rules of a deleted
// policy go away, also if the objects of an older version cannot be removed.
func TestLegacyCleanupErrorKeepsNoOldRules(t *testing.T) {
	c, newNS := nftest.OpenSystemConn(t, true, DEBUG)
	defer nftest.CleanupSystemConn(t, newNS, DEBUG)
	defer c.FlushRuleset()
	defer c.CloseLasting()
	c.FlushRuleset()
	pod, podInfo := rebuildTestPod()
	kept, deleted := ingressPolicy("kept", "policy-net-1"), ingressPolicy("deleted", "policy-net-1")
	apply := func(policies ...*multiv1beta1.MultiNetworkPolicy) error {
		return ApplyPolicyRulesForPodAndFamily(context.Background(), newTestPolicyDeps(), controllers.CommonRuleConfig{}, policyMapOf(policies...), pod, podInfo, c)
	}
	if err := apply(kept, deleted); err != nil {
		t.Fatalf("first apply: %v", err)
	}

	// The table has another owner, so the kernel rejects each change by c.
	owner, err := nftables.New(nftables.WithNetNSFd(int(newNS)), nftables.AsLasting())
	if err != nil {
		t.Fatal(err)
	}
	defer owner.CloseLasting()
	legacy := owner.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: legacyFilterTableName, Flags: nftables.TableFlagOwner})
	owner.AddChain(&nftables.Chain{Name: ingressChain, Table: legacy})
	if err := owner.Flush(); err != nil {
		t.Fatalf("add the objects of an older version: %v", err)
	}

	if err := apply(kept); err == nil || !strings.Contains(err.Error(), "cleanup legacy tables") {
		t.Fatalf("ApplyPolicyRulesForPodAndFamily() error = %v, want the legacy cleanup", err)
	}
	comments := strings.Join(chainComments(t, c, ingressChain), "\n")
	if strings.Contains(comments, "testns1/deleted") || !strings.Contains(comments, "testns1/kept") {
		t.Errorf("rules = %s, want only the policy testns1/kept", comments)
	}
}

// TestInvalidEntryDoesNotBlockOtherRules checks that an entry that is not valid
// gives an error and allows nothing, while the other entries apply and a deleted
// policy goes away.
func TestInvalidEntryDoesNotBlockOtherRules(t *testing.T) {
	c, newNS := nftest.OpenSystemConn(t, true, DEBUG)
	defer nftest.CleanupSystemConn(t, newNS, DEBUG)
	defer c.FlushRuleset()
	defer c.CloseLasting()
	c.FlushRuleset()
	pod, podInfo := rebuildTestPod()
	deleted := ingressPolicy("deleted", "policy-net-1")
	invalid := ingressPolicy("invalid", "policy-net-1", intstr.FromString("http"), intstr.FromInt32(80))
	podInfo.Rebuild = true

	for _, policies := range []controllers.PolicyMap{policyMapOf(deleted, invalid), policyMapOf(invalid)} {
		err := ApplyPolicyRulesForPodAndFamily(context.Background(), newTestPolicyDeps(), controllers.CommonRuleConfig{}, policies, pod, podInfo, c)
		if err == nil || !strings.Contains(err.Error(), "named port") {
			t.Fatalf("ApplyPolicyRulesForPodAndFamily() error = %v, want the named port", err)
		}
		if podInfo.Rebuild {
			t.Error("Rebuild is still set, although the tables are in place")
		}
	}
	comments := strings.Join(chainComments(t, c, ingressChain), "\n")
	if strings.Contains(comments, "testns1/deleted") || !strings.Contains(comments, "testns1/invalid") || !strings.Contains(comments, "drop-remaining") {
		t.Errorf("rules = %s, want only the policy testns1/invalid and drop-remaining", comments)
	}
	// Four rules per entry: mark reset, jump to ports, jump to peers, mark check.
	if entries := chainComments(t, c, ingressChain+"-testns1-invalid"); len(entries) != 4 {
		t.Errorf("rules of the policy = %q, want only those of the second entry", entries)
	}
}

// TestEditToInvalidEntryRemovesItsRules checks that a later apply removes the
// rules, chains and sets of an entry that is no longer valid, and keeps those of
// the other entry, so that the pod ends with the same objects as a new pod.
func TestEditToInvalidEntryRemovesItsRules(t *testing.T) {
	c, newNS := nftest.OpenSystemConn(t, true, DEBUG)
	defer nftest.CleanupSystemConn(t, newNS, DEBUG)
	defer c.FlushRuleset()
	defer c.CloseLasting()
	pod, podInfo := rebuildTestPod()
	apply := func(port intstr.IntOrString) error {
		return ApplyPolicyRulesForPodAndFamily(context.Background(), newTestPolicyDeps(), controllers.CommonRuleConfig{}, policyMapOf(ingressPolicy("p", "policy-net-1", port, intstr.FromInt32(80))), pod, podInfo, c)
	}
	// objects lists the rules of each chain and the elements of each set.
	objects := func() map[string][]string {
		t.Helper()
		got := map[string][]string{}
		chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
		if err != nil {
			t.Fatal(err)
		}
		for _, chain := range chains {
			if chain.Table.Name == FilterTableName {
				got["chain "+chain.Name] = chainComments(t, c, chain.Name)
			}
		}
		sets, err := c.GetSets(&nftables.Table{Family: nftables.TableFamilyINet, Name: FilterTableName})
		if err != nil {
			t.Fatal(err)
		}
		for _, set := range sets {
			elements, err := c.GetSetElements(set)
			if err != nil {
				t.Fatal(err)
			}
			keys := []string{}
			for _, element := range elements {
				keys = append(keys, fmt.Sprintf("%x", element.Key))
			}
			slices.Sort(keys)
			got["set "+set.Name] = keys
		}
		return got
	}
	named := intstr.FromString("http")

	c.FlushRuleset()
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := apply(named); err == nil || !strings.Contains(err.Error(), "named port") {
		t.Fatalf("apply to a new pod: error = %v, want the named port", err)
	}
	want := objects()

	c.FlushRuleset()
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := apply(intstr.FromInt32(8080)); err != nil {
		t.Fatalf("apply the valid policy: %v", err)
	}
	if reflect.DeepEqual(objects(), want) {
		t.Fatal("the valid entry has no objects of its own")
	}
	if err := apply(named); err == nil || !strings.Contains(err.Error(), "named port") {
		t.Fatalf("apply after the edit: error = %v, want the named port", err)
	}
	if got := objects(); !reflect.DeepEqual(got, want) {
		t.Errorf("objects after the edit = %q, want %q", got, want)
	}
}
