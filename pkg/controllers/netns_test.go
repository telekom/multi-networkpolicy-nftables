package controllers

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	pb "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type fakeRuntimeConn struct {
	t               *testing.T
	response        *pb.ContainerStatusResponse
	err             error
	gotContainerID  string
	statusCallCount int
}

func (f *fakeRuntimeConn) Invoke(_ context.Context, method string, args interface{}, reply interface{}, _ ...grpc.CallOption) error {
	f.t.Helper()
	if method != pb.RuntimeService_ContainerStatus_FullMethodName {
		f.t.Fatalf("Invoke() method = %q, want %q", method, pb.RuntimeService_ContainerStatus_FullMethodName)
	}
	req, ok := args.(*pb.ContainerStatusRequest)
	if !ok {
		f.t.Fatalf("Invoke() args = %T, want *ContainerStatusRequest", args)
	}
	f.statusCallCount++
	f.gotContainerID = req.ContainerId
	if f.err != nil {
		return f.err
	}
	got, ok := reply.(*pb.ContainerStatusResponse)
	if !ok {
		f.t.Fatalf("Invoke() reply = %T, want *ContainerStatusResponse", reply)
	}
	if f.response != nil {
		proto.Merge(got, f.response)
	}
	return nil
}

func (f *fakeRuntimeConn) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	f.t.Helper()
	return nil, fmt.Errorf("unexpected stream call")
}

func TestGetPodNetNSPathWithContext(t *testing.T) {
	t.Parallel()

	criErr := errors.New("container status failed")
	tests := []struct {
		name            string
		statuses        []corev1.ContainerStatus
		response        *pb.ContainerStatusResponse
		criErr          error
		wantPath        string
		wantContainerID string
		wantErr         string
	}{
		{
			name: "selects running status with container ID",
			statuses: []corev1.ContainerStatus{
				{Name: "init"},
				{Name: "app", ContainerID: "cri-o://container-a", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
			response:        containerStatusWithInfo(`{"pid":1234}`),
			wantPath:        "/proc/1234/ns/net",
			wantContainerID: "container-a",
		},
		{
			name: "falls back to first non-empty container ID",
			statuses: []corev1.ContainerStatus{
				{Name: "init"},
				{Name: "app", ContainerID: "containerd://container-b"},
			},
			response:        containerStatusWithInfo(`{"pid":4321}`),
			wantPath:        "/proc/4321/ns/net",
			wantContainerID: "container-b",
		},
		{
			name:     "rejects all empty container IDs",
			statuses: []corev1.ContainerStatus{{Name: "app"}},
			wantErr:  "no container ID",
		},
		{
			name:     "rejects malformed container ID",
			statuses: []corev1.ContainerStatus{{Name: "app", ContainerID: "container-a"}},
			wantErr:  "invalid container ID",
		},
		{
			name:            "returns CRI errors",
			statuses:        []corev1.ContainerStatus{{Name: "app", ContainerID: "cri-o://container-a", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}},
			criErr:          criErr,
			wantContainerID: "container-a",
			wantErr:         criErr.Error(),
		},
		{
			name:            "rejects missing pid",
			statuses:        []corev1.ContainerStatus{{Name: "app", ContainerID: "cri-o://container-a", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}},
			response:        containerStatusWithInfo(`{"state":"running"}`),
			wantContainerID: "container-a",
			wantErr:         "cannot get pid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			conn := &fakeRuntimeConn{t: t, response: tt.response, err: tt.criErr}
			got, err := GetPodNetNSPathWithContext(context.Background(), pb.NewRuntimeServiceClient(conn), podWithContainerStatuses(tt.statuses))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("GetPodNetNSPathWithContext() error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetPodNetNSPathWithContext() error = %v", err)
			}
			if got != tt.wantPath {
				t.Fatalf("GetPodNetNSPathWithContext() = %q, want %q", got, tt.wantPath)
			}
			if conn.gotContainerID != tt.wantContainerID {
				t.Fatalf("CRI container ID = %q, want %q", conn.gotContainerID, tt.wantContainerID)
			}
		})
	}
}

func TestNewPodInfoFromPodSkipsNetNSWithoutRelevantInterfaces(t *testing.T) {
	t.Parallel()

	conn := &fakeRuntimeConn{t: t, response: containerStatusWithInfo(`{"pid":1234}`)}
	pod := podWithNetworkAnnotations()

	podInfo, err := NewPodInfoFromPod(context.Background(), pod, pb.NewRuntimeServiceClient(conn), "node-a", []string{"macvlan"}, &mockNetDefResolver{pluginType: "bridge"})
	if err != nil {
		t.Fatalf("NewPodInfoFromPod() error = %v", err)
	}
	if len(podInfo.Interfaces) != 0 {
		t.Fatalf("interfaces length = %d, want 0", len(podInfo.Interfaces))
	}
	if podInfo.NetNSPath != "" {
		t.Fatalf("NetNSPath = %q, want empty", podInfo.NetNSPath)
	}
	if conn.statusCallCount != 0 {
		t.Fatalf("ContainerStatus calls = %d, want 0", conn.statusCallCount)
	}
}

func TestNewPodInfoFromPodPropagatesNetNSError(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("container not found")
	pod := podWithNetworkAnnotations()
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", ContainerID: "cri-o://container-a", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}

	_, err := NewPodInfoFromPod(context.Background(), pod, pb.NewRuntimeServiceClient(&fakeRuntimeConn{t: t, err: wantErr}), "node-a", []string{"bridge"}, &mockNetDefResolver{pluginType: "bridge"})
	if !errors.Is(err, wantErr) {
		t.Fatalf("NewPodInfoFromPod() error = %v, want %v", err, wantErr)
	}
}

func TestNewPodInfoFromPodResolvesOnlyExactLocalNode(t *testing.T) {
	for _, tt := range []struct {
		name, hostname, nodeName string
		wantCalls                int
	}{
		{"local", "node-a.example.com", "node-a.example.com", 1},
		{"different domain", "node-a.example.com", "node-a.other.com", 0},
		{"short name", "node-a", "node-a.example.com", 0},
		{"unscheduled", "node-a", "", 0},
		{"empty names", "", "", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := &fakeRuntimeConn{t: t, response: containerStatusWithInfo(`{"pid":1234}`)}
			pod := podWithNetworkAnnotations()
			pod.Spec.NodeName = tt.nodeName
			pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", ContainerID: "cri-o://container-a"}}
			info, err := NewPodInfoFromPod(context.Background(), pod, pb.NewRuntimeServiceClient(conn), tt.hostname, []string{"bridge"}, &mockNetDefResolver{pluginType: "bridge"})
			if err != nil {
				t.Fatal(err)
			}
			if len(info.Interfaces) != 1 || conn.statusCallCount != tt.wantCalls {
				t.Fatalf("interfaces=%d, CRI calls=%d; want one interface and %d calls", len(info.Interfaces), conn.statusCallCount, tt.wantCalls)
			}
			if (info.NetNSPath != "") != (tt.wantCalls == 1) {
				t.Fatalf("unexpected netns path %q for node %q", info.NetNSPath, tt.nodeName)
			}
		})
	}
}

func podWithContainerStatuses(statuses []corev1.ContainerStatus) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pod-a", Namespace: "ns-a"},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			ContainerStatuses: statuses,
		},
	}
}

func containerStatusWithInfo(info string) *pb.ContainerStatusResponse {
	return &pb.ContainerStatusResponse{
		Info: map[string]string{"info": info},
	}
}

// fakeNetDefs resolves plugin types from a fixed set of net-attach-defs and
// returns NotFound for any other name.
type fakeNetDefs map[types.NamespacedName]string

func (f fakeNetDefs) GetPluginType(_ context.Context, nn types.NamespacedName) (string, error) {
	if t, ok := f[nn]; ok {
		return t, nil
	}
	return "", apierrors.NewNotFound(schema.GroupResource{Group: "k8s.cni.cncf.io", Resource: "network-attachment-definitions"}, nn.String())
}

// TestNewPodInfoFromPodDefaultNetwork covers pods whose primary network is a
// net-attach-def selected with the Multus default-network annotation. The
// network-status entries are written the way Multus writes them: always
// "<namespace>/<name>", with an unqualified default-network name resolved in
// the Multus namespace (kube-system), not the pod namespace.
func TestNewPodInfoFromPodDefaultNetwork(t *testing.T) {
	t.Parallel()

	nads := fakeNetDefs{
		{Namespace: "ns-a", Name: "net-a"}:              "macvlan",
		{Namespace: "ns-a", Name: "net-b"}:              "macvlan",
		{Namespace: "kube-system", Name: "net-a"}:       "macvlan",
		{Namespace: "kube-system", Name: "calico-conf"}: "calico",
	}
	eth0 := func(name string) InterfaceInfo {
		return InterfaceInfo{NetattachName: name, InterfaceName: "eth0", InterfaceType: "macvlan", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}
	}
	net1 := InterfaceInfo{NetattachName: "ns-a/net-b", InterfaceName: "net1", InterfaceType: "macvlan", IPs: []netip.Addr{netip.MustParseAddr("10.1.0.2")}}
	status := func(defaultName string) string {
		return `[{"name":"` + defaultName + `","interface":"eth0","ips":["10.0.0.2"],"default":true},
			{"name":"ns-a/net-b","interface":"net1","ips":["10.1.0.2"]}]`
	}

	tests := []struct {
		name        string
		annotations map[string]string
		disabled    bool // without --enable-default-network-filtering
		wantIfaces  []InterfaceInfo
	}{
		{
			name: "default network is not policed unless enabled",
			annotations: map[string]string{
				DefaultNetworkAnnotation:            "net-a",
				"k8s.v1.cni.cncf.io/networks":       "net-b",
				"k8s.v1.cni.cncf.io/network-status": status("kube-system/net-a"),
			},
			disabled:   true,
			wantIfaces: []InterfaceInfo{net1},
		},
		{
			// As before the flag existed: the secondary network puts the
			// net-attach-def into the plugin map, and eth0 matches it too.
			name: "default network also requested as a secondary network, not enabled",
			annotations: map[string]string{
				DefaultNetworkAnnotation:      "ns-a/net-b",
				"k8s.v1.cni.cncf.io/networks": "net-b",
				"k8s.v1.cni.cncf.io/network-status": `[{"name":"ns-a/net-b","interface":"eth0","ips":["10.0.0.2"],"default":true},
					{"name":"ns-a/net-b","interface":"net1","ips":["10.1.0.2"]}]`,
			},
			disabled:   true,
			wantIfaces: []InterfaceInfo{eth0("ns-a/net-b"), net1},
		},
		{
			name: "qualified default network only",
			annotations: map[string]string{
				DefaultNetworkAnnotation:            "ns-a/net-a",
				"k8s.v1.cni.cncf.io/network-status": `[{"name":"ns-a/net-a","interface":"eth0","ips":["10.0.0.2"],"default":true}]`,
			},
			wantIfaces: []InterfaceInfo{eth0("ns-a/net-a")},
		},
		{
			name: "unqualified default network resolves in the Multus namespace",
			annotations: map[string]string{
				DefaultNetworkAnnotation:            `[{"name":"net-a","ips":["10.0.0.2/24"]}]`,
				"k8s.v1.cni.cncf.io/network-status": `[{"name":"kube-system/net-a","interface":"eth0","ips":["10.0.0.2"],"default":true}]`,
			},
			wantIfaces: []InterfaceInfo{eth0("kube-system/net-a")},
		},
		{
			name: "default network combined with a secondary network",
			annotations: map[string]string{
				DefaultNetworkAnnotation:            "net-a",
				"k8s.v1.cni.cncf.io/networks":       "net-b",
				"k8s.v1.cni.cncf.io/network-status": status("kube-system/net-a"),
			},
			wantIfaces: []InterfaceInfo{eth0("kube-system/net-a"), net1},
		},
		{
			// A failed default-network lookup must not cost the pod its
			// secondary-network enforcement.
			name: "missing default net-attach-def keeps the secondary network",
			annotations: map[string]string{
				DefaultNetworkAnnotation:            "missing",
				"k8s.v1.cni.cncf.io/networks":       "net-b",
				"k8s.v1.cni.cncf.io/network-status": status("kube-system/missing"),
			},
			wantIfaces: []InterfaceInfo{net1},
		},
		{
			name: "default network with an unconfigured plugin type keeps the secondary network",
			annotations: map[string]string{
				DefaultNetworkAnnotation:            "calico-conf",
				"k8s.v1.cni.cncf.io/networks":       "net-b",
				"k8s.v1.cni.cncf.io/network-status": status("kube-system/calico-conf"),
			},
			wantIfaces: []InterfaceInfo{net1},
		},
		{
			name: "default network also requested as a secondary network",
			annotations: map[string]string{
				DefaultNetworkAnnotation:      "ns-a/net-b",
				"k8s.v1.cni.cncf.io/networks": "net-b",
				"k8s.v1.cni.cncf.io/network-status": `[{"name":"ns-a/net-b","interface":"eth0","ips":["10.0.0.2"],"default":true},
					{"name":"ns-a/net-b","interface":"net1","ips":["10.1.0.2"]}]`,
			},
			wantIfaces: []InterfaceInfo{eth0("ns-a/net-b"), net1},
		},
		{
			name: "cluster default network is not policed without the annotation",
			annotations: map[string]string{
				"k8s.v1.cni.cncf.io/networks":       "net-b",
				"k8s.v1.cni.cncf.io/network-status": status("kube-system/net-a"),
			},
			wantIfaces: []InterfaceInfo{net1},
		},
		{
			name: "default entry that is not a net-attach-def is ignored",
			annotations: map[string]string{
				DefaultNetworkAnnotation:            "net-a",
				"k8s.v1.cni.cncf.io/networks":       "net-b",
				"k8s.v1.cni.cncf.io/network-status": status("k8s-pod-network"),
			},
			wantIfaces: []InterfaceInfo{net1},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "pod-a", Namespace: "ns-a", Annotations: tc.annotations},
				Spec:       corev1.PodSpec{NodeName: "node-a"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			}

			var defaultNet NetDefResolver
			if !tc.disabled {
				defaultNet = nads
			}
			podInfo, err := NewPodInfoFromPodWithDefaultNetwork(context.Background(), pod, nil, "node-a", []string{"macvlan"}, nads, defaultNet)
			if err != nil {
				t.Fatalf("NewPodInfoFromPod() error = %v", err)
			}
			if !reflect.DeepEqual(podInfo.Interfaces, tc.wantIfaces) {
				t.Errorf("interfaces = %+v, want %+v", podInfo.Interfaces, tc.wantIfaces)
			}
		})
	}
}

// TestNewPodInfoFromPodDefaultNetworkCanceled checks that a canceled lookup of
// the default network fails the pod instead of dropping its eth0.
func TestNewPodInfoFromPodDefaultNetworkCanceled(t *testing.T) {
	t.Parallel()

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pod-a", Namespace: "ns-a", Annotations: map[string]string{
			DefaultNetworkAnnotation:            "net-a",
			"k8s.v1.cni.cncf.io/network-status": `[{"name":"kube-system/net-a","interface":"eth0","ips":["10.0.0.2"],"default":true}]`,
		}},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewPodInfoFromPodWithDefaultNetwork(ctx, pod, nil, "node-a", []string{"macvlan"}, fakeNetDefs{}, fakeNetDefs{}); err == nil {
		t.Fatal("NewPodInfoFromPodWithDefaultNetwork() error = nil, want the lookup error")
	}
}

// TestLastKnownResolverKeepsDefaultNetworkPoliced checks that a default
// net-attach-def that was resolved once keeps eth0 policed after it is deleted,
// and that one that was never resolved only costs the pod its eth0.
func TestLastKnownResolverKeepsDefaultNetworkPoliced(t *testing.T) {
	t.Parallel()

	defaultNAD := types.NamespacedName{Namespace: "kube-system", Name: "net-a"}
	nads := fakeNetDefs{
		defaultNAD:                         "macvlan",
		{Namespace: "ns-a", Name: "net-b"}: "macvlan",
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pod-a", Namespace: "ns-a", Annotations: map[string]string{
			DefaultNetworkAnnotation:      "net-a",
			"k8s.v1.cni.cncf.io/networks": "net-b",
			"k8s.v1.cni.cncf.io/network-status": `[{"name":"kube-system/net-a","interface":"eth0","ips":["10.0.0.2"],"default":true},
				{"name":"ns-a/net-b","interface":"net1","ips":["10.1.0.2"]}]`,
		}},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	interfaces := func(defaultNet NetDefResolver) []string {
		t.Helper()
		podInfo, err := NewPodInfoFromPodWithDefaultNetwork(context.Background(), pod, nil, "node-a", []string{"macvlan"}, nads, defaultNet)
		if err != nil {
			t.Fatalf("NewPodInfoFromPodWithDefaultNetwork() error = %v", err)
		}
		var names []string
		for _, i := range podInfo.Interfaces {
			names = append(names, i.InterfaceName)
		}
		return names
	}

	seen := &LastKnownResolver{Resolver: nads}
	if got, want := interfaces(seen), []string{"eth0", "net1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("interfaces = %v, want %v", got, want)
	}
	delete(nads, defaultNAD)
	if got, want := interfaces(seen), []string{"eth0", "net1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("after the net-attach-def is gone: interfaces = %v, want %v", got, want)
	}
	// A daemon that never saw the net-attach-def cannot know its plugin type.
	if got, want := interfaces(&LastKnownResolver{Resolver: nads}), []string{"net1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("never resolved: interfaces = %v, want %v", got, want)
	}
}
