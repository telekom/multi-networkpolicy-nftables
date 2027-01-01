package controllers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	netdefv1 "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/apis/k8s.cni.cncf.io/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

type pluginTypes map[string]string

func (p pluginTypes) GetPluginType(_ context.Context, name types.NamespacedName) (string, error) {
	return p[name.Name], nil
}

func TestNewPodInfoFromPodOnlyUnhandledNetworks(t *testing.T) {
	status := func(names ...string) string {
		s := `[{"name":"default-net","interface":"eth0","default":true}`
		for i, name := range names {
			s += fmt.Sprintf(`,{"name":"ns-a/%s","interface":"net%d"}`, name, i+1)
		}
		return s + "]"
	}
	for _, tt := range []struct {
		name, networks, status string
		want                   bool
	}{
		{"only unhandled networks", "sriov", status("sriov"), true},
		{"the same unhandled network twice", "sriov,sriov", status("sriov", "sriov"), true},
		{"no annotation", "", status("macvlan"), false},
		{"annotation that cannot be parsed", "[{", status("macvlan"), false},
		{"handled network missing in the status", "sriov,macvlan", status("sriov"), false},
		{"unhandled network missing in the status", "sriov,bridge", status("sriov"), false},
		{"status with a network that is not selected", "sriov", status("sriov", "macvlan"), false},
		{"status with only the default network", "sriov", status(), false},
		{"no status", "sriov", "", false},
		{"status that cannot be parsed", "sriov", "[{", false},
		{"status that can be parsed only in part", "sriov", `[{"name":"ns-a/sriov","interface":123}]`, false},
		{"network without a plugin type", "sriov,untyped", status("sriov", "untyped"), false},
		{"handled network", "sriov,macvlan", status("sriov", "macvlan"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pod := podWithContainerStatuses(nil)
			pod.Annotations = map[string]string{}
			if tt.networks != "" {
				pod.Annotations[netdefv1.NetworkAttachmentAnnot] = tt.networks
			}
			if tt.status != "" {
				pod.Annotations[netdefv1.NetworkStatusAnnot] = tt.status
			}
			info, err := NewPodInfoFromPod(context.Background(), pod, nil, "", []string{"macvlan"},
				pluginTypes{"sriov": "sriov", "bridge": "bridge", "macvlan": "macvlan", "untyped": ""})
			if err != nil {
				t.Fatal(err)
			}
			if info.OnlyUnhandledNetworks != tt.want {
				t.Errorf("OnlyUnhandledNetworks = %t, want %t", info.OnlyUnhandledNetworks, tt.want)
			}
		})
	}
}

// TestNewPodInfoFromPodIgnoresPartOfStatus checks that a status that can be
// parsed only in part gives no interfaces, so that the tables of the pod stay.
func TestNewPodInfoFromPodIgnoresPartOfStatus(t *testing.T) {
	pod := podWithContainerStatuses(nil)
	pod.Annotations = map[string]string{
		netdefv1.NetworkAttachmentAnnot: "macvlan,bridge",
		netdefv1.NetworkStatusAnnot:     `[{"name":"ns-a/macvlan","interface":"net1"},{"name":"ns-a/bridge","interface":123}]`,
	}
	info, err := NewPodInfoFromPod(context.Background(), pod, nil, "", []string{"macvlan", "bridge"}, pluginTypes{"macvlan": "macvlan", "bridge": "bridge"})
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Interfaces) != 0 || info.OnlyUnhandledNetworks || info.HandledInterfacesComplete {
		t.Errorf("Interfaces = %v, OnlyUnhandledNetworks = %t, HandledInterfacesComplete = %t, want none, false and false",
			info.Interfaces, info.OnlyUnhandledNetworks, info.HandledInterfacesComplete)
	}
}

func TestNewPodInfoFromPodHandledInterfacesCompleteness(t *testing.T) {
	for _, tt := range []struct {
		name         string
		networks     string
		status       string
		handled      []string
		wantCount    int
		wantComplete bool
	}{
		{
			name:     "all handled networks listed with interfaces",
			networks: "macvlan,bridge", status: `[{"name":"ns-a/macvlan","interface":"net1"},{"name":"ns-a/bridge","interface":"net2"}]`,
			handled: []string{"macvlan", "bridge"}, wantCount: 2, wantComplete: true,
		},
		{
			name:     "one handled network missing from status",
			networks: "macvlan,bridge", status: `[{"name":"ns-a/macvlan","interface":"net1"}]`,
			handled: []string{"macvlan", "bridge"}, wantCount: 1, wantComplete: false,
		},
		{
			name:     "handled network without interface name",
			networks: "macvlan", status: `[{"name":"ns-a/macvlan"}]`,
			handled: []string{"macvlan"}, wantCount: 1, wantComplete: false,
		},
		{
			name:     "unhandled network missing from status",
			networks: "macvlan,sriov", status: `[{"name":"ns-a/macvlan","interface":"net1"}]`,
			handled: []string{"macvlan"}, wantCount: 1, wantComplete: true,
		},
		{
			name:     "status cannot be parsed",
			networks: "macvlan,bridge", status: `[{"name":"ns-a/macvlan","interface":"net1"},{"name":"ns-a/bridge","interface":123}]`,
			handled: []string{"macvlan", "bridge"}, wantCount: 0, wantComplete: false,
		},
		{
			name:     "no status annotation",
			networks: "macvlan", status: ``,
			handled: []string{"macvlan"}, wantCount: 0, wantComplete: false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pod := podWithContainerStatuses(nil)
			pod.Annotations = map[string]string{
				netdefv1.NetworkAttachmentAnnot: tt.networks,
			}
			if tt.status != "" {
				pod.Annotations[netdefv1.NetworkStatusAnnot] = tt.status
			}
			info, err := NewPodInfoFromPod(context.Background(), pod, nil, "", tt.handled,
				pluginTypes{"macvlan": "macvlan", "bridge": "bridge", "sriov": "sriov"})
			if err != nil {
				t.Fatal(err)
			}
			if len(info.Interfaces) != tt.wantCount {
				t.Errorf("len(Interfaces) = %d, want %d (%#v)", len(info.Interfaces), tt.wantCount, info.Interfaces)
			}
			if info.HandledInterfacesComplete != tt.wantComplete {
				t.Errorf("HandledInterfacesComplete = %t, want %t", info.HandledInterfacesComplete, tt.wantComplete)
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
