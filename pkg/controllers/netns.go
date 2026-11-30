package controllers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	netdefv1 "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/apis/k8s.cni.cncf.io/v1"
	netdefutils "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/utils"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	pb "k8s.io/cri-api/pkg/apis/runtime/v1"
	"k8s.io/klog/v2"
)

// DefaultNetworkAnnotation is the Multus annotation that replaces a pod's
// default (primary) network with a NetworkAttachmentDefinition.
const DefaultNetworkAnnotation = "v1.multus-cni.io/default-network"

// defaultNetworkAttachment returns the net-attach-def that Multus attached as
// the pod's primary network for DefaultNetworkAnnotation. Multus resolves the
// annotation itself (an unqualified name lives in its multusNamespace, not the
// pod namespace) and records the result as the default network-status entry,
// named "<namespace>/<name>"; see tryLoadK8sPodDefaultNetwork in multus-cni.
func defaultNetworkAttachment(pod *corev1.Pod, statuses []netdefv1.NetworkStatus) (types.NamespacedName, bool) {
	if _, ok := pod.Annotations[DefaultNetworkAnnotation]; !ok {
		return types.NamespacedName{}, false
	}
	for _, s := range statuses {
		if !s.Default {
			continue
		}
		// Only a net-attach-def delegate is recorded as "<namespace>/<name>".
		namespace, name, ok := strings.Cut(s.Name, "/")
		if !ok {
			return types.NamespacedName{}, false
		}
		return types.NamespacedName{Namespace: namespace, Name: name}, true
	}
	return types.NamespacedName{}, false
}

// LastKnownResolver wraps a NetDefResolver for default networks. When a lookup
// fails it answers with the plugin type it last resolved for that
// net-attach-def, so a deleted or broken net-attach-def does not take a policed
// interface out of enforcement.
//
// ponytail: entries are never removed; bounded by the number of
// net-attach-defs used as default networks.
type LastKnownResolver struct {
	Resolver NetDefResolver
	known    sync.Map // types.NamespacedName -> plugin type
}

// GetPluginType implements NetDefResolver.
func (l *LastKnownResolver) GetPluginType(ctx context.Context, namespacedName types.NamespacedName) (string, error) {
	pluginType, err := l.Resolver.GetPluginType(ctx, namespacedName)
	if err == nil {
		l.known.Store(namespacedName, pluginType)
		return pluginType, nil
	}
	if last, ok := l.known.Load(namespacedName); ok {
		klog.Errorf("default network %s: keeping last known plugin type %q: %v", namespacedName, last, err)
		return last.(string), nil
	}
	return "", err
}

// GetPodNetNSPathWithContext resolves the pod network namespace path via CRI.
func GetPodNetNSPathWithContext(ctx context.Context, criClient pb.RuntimeServiceClient, pod *corev1.Pod) (string, error) {
	netnsPath := ""

	if pod.Status.Phase != corev1.PodRunning {
		return "", fmt.Errorf("pod is not running")
	}

	if len(pod.Status.ContainerStatuses) == 0 {
		return "", fmt.Errorf("no container status")
	}

	containerIDRaw := selectContainerID(pod.Status.ContainerStatuses)
	if containerIDRaw == "" {
		return "", fmt.Errorf("no container ID")
	}
	runtimeKind, containerID, ok := strings.Cut(containerIDRaw, "://")
	if !ok || containerID == "" {
		return "", fmt.Errorf("invalid container ID %q", containerIDRaw)
	}

	switch runtimeKind {
	default:
		if criClient == nil {
			return "", fmt.Errorf("cannot find cri client")
		}
		request := &pb.ContainerStatusRequest{
			ContainerId: containerID,
			Verbose:     true,
		}
		rpcCtx, rpcCancel := context.WithTimeout(ctx, 10*time.Second)
		defer rpcCancel()
		r, err := criClient.ContainerStatus(rpcCtx, request)
		if err != nil {
			return "", fmt.Errorf("cannot get containerStatus: %w", err)
		}

		info := r.GetInfo()
		var infop interface{}
		err = json.Unmarshal([]byte(info["info"]), &infop)
		if err != nil {
			return "", fmt.Errorf("cannot unmarshal containerStatus info: %w", err)
		}
		pid, ok := infop.(map[string]interface{})["pid"].(float64)
		if !ok {
			return "", fmt.Errorf("cannot get pid from containerStatus info")
		}
		netnsPath = fmt.Sprintf("/proc/%d/ns/net", int(pid))
	}

	return netnsPath, nil
}

func selectContainerID(statuses []corev1.ContainerStatus) string {
	for _, status := range statuses {
		if status.ContainerID != "" && status.State.Running != nil {
			return status.ContainerID
		}
	}
	for _, status := range statuses {
		if status.ContainerID != "" {
			return status.ContainerID
		}
	}
	return ""
}

// parseInterfaceIPs converts the string IPs reported by the Multus
// network-status annotation into typed netip.Addr values. Unparseable entries
// are logged and skipped rather than failing the whole pod.
func parseInterfaceIPs(ips []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ips {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			klog.V(4).Infof("skipping unparseable interface IP %q: %v", s, err)
			continue
		}
		out = append(out, addr)
	}
	return out
}

// NewPodInfoFromPod builds PodInfo for a pod using CRI and network definitions.
// It does not look up the pod's default network, so the primary interface is
// only policed when its net-attach-def is also one of the pod's secondary
// networks.
func NewPodInfoFromPod(ctx context.Context, pod *corev1.Pod, criClient pb.RuntimeServiceClient, hostname string, networkPlugins []string, netdefResolver NetDefResolver) (*PodInfo, error) {
	return NewPodInfoFromPodWithDefaultNetwork(ctx, pod, criClient, hostname, networkPlugins, netdefResolver, nil)
}

// NewPodInfoFromPodWithDefaultNetwork is NewPodInfoFromPod with a resolver for
// the net-attach-def behind the pod's primary interface
// (DefaultNetworkAnnotation). A nil defaultNetResolver skips that lookup.
func NewPodInfoFromPodWithDefaultNetwork(ctx context.Context, pod *corev1.Pod, criClient pb.RuntimeServiceClient, hostname string, networkPlugins []string, netdefResolver, defaultNetResolver NetDefResolver) (*PodInfo, error) {
	var statuses []netdefv1.NetworkStatus
	var netnsPath string
	var netifs []InterfaceInfo
	// get network information only if the pod is ready
	if IsMultiNetworkpolicyTarget(pod) {
		networks, err := netdefutils.ParsePodNetworkAnnotation(pod)
		if err != nil {
			if _, ok := err.(*netdefv1.NoK8sNetworkError); !ok {
				klog.Errorf("failed to get pod network annotation: %v", err)
			}
		}
		// parse networkStatus
		statuses, err = netdefutils.GetNetworkStatus(pod)
		if err != nil {
			klog.Errorf("failed to get pod(%s/%s) network status: %v", pod.Namespace, pod.Name, err)
		}

		klog.V(1).Infof("pod:%s/%s %s/%s", pod.Namespace, pod.Name, hostname, pod.Spec.NodeName)

		// netdefname -> plugin name map
		networkPluginsMap := make(map[types.NamespacedName]string)
		if networks == nil {
			klog.V(8).Infof("%s/%s: NO NET", pod.Namespace, pod.Name)
		} else {
			klog.V(8).Infof("%s/%s: net: %v", pod.Namespace, pod.Name, networks)
		}
		for _, n := range networks {
			namespace := pod.Namespace
			if n.Namespace != "" {
				namespace = n.Namespace
			}
			namespacedName := types.NamespacedName{Namespace: namespace, Name: n.Name}
			if _, ok := networkPluginsMap[namespacedName]; ok {
				continue
			}
			pluginType, err := netdefResolver.GetPluginType(ctx, namespacedName)
			if err != nil {
				return nil, fmt.Errorf("resolve plugin type for network attachment %s: %w", namespacedName, err)
			}
			klog.V(8).Infof("networkPlugins[%s], %v", namespacedName, pluginType)
			networkPluginsMap[namespacedName] = pluginType
		}
		if namespacedName, ok := defaultNetworkAttachment(pod, statuses); ok && defaultNetResolver != nil {
			if _, seen := networkPluginsMap[namespacedName]; !seen {
				// Skip only the default network on error, so secondary networks
				// stay enforced.
				pluginType, err := defaultNetResolver.GetPluginType(ctx, namespacedName)
				if ctx.Err() != nil {
					// Not a verdict on the net-attach-def: retry instead of
					// applying the pod without its primary interface.
					return nil, fmt.Errorf("resolve plugin type for default network %s: %w", namespacedName, err)
				}
				if err != nil {
					klog.Errorf("pod %s/%s: skipping default network %s: %v", pod.Namespace, pod.Name, namespacedName, err)
				} else {
					networkPluginsMap[namespacedName] = pluginType
				}
			}
		}
		klog.V(6).Infof("netdef->pluginMap: %v", networkPluginsMap)

		// match it with
		for _, s := range statuses {
			var netNamespace, netName string
			slashItems := strings.Split(s.Name, "/")
			if len(slashItems) == 2 {
				netNamespace = strings.TrimSpace(slashItems[0])
				netName = slashItems[1]
			} else {
				netNamespace = pod.Namespace
				netName = s.Name
			}
			namespacedName := types.NamespacedName{Namespace: netNamespace, Name: netName}

			for _, pluginName := range networkPlugins {
				if networkPluginsMap[namespacedName] == pluginName {
					netifs = append(netifs, InterfaceInfo{
						NetattachName: s.Name,
						InterfaceName: s.Interface,
						InterfaceType: networkPluginsMap[namespacedName],
						IPs:           parseInterfaceIPs(s.IPs),
					})
				}
			}
		}

		if len(netifs) > 0 && hostname != "" && hostname == pod.Spec.NodeName && criClient != nil {
			netnsPath, err = GetPodNetNSPathWithContext(ctx, criClient, pod)
			if err != nil {
				return nil, fmt.Errorf("resolve pod network namespace: %w", err)
			}
			klog.V(8).Infof("NetnsPath: %s", netnsPath)
		}

		klog.V(6).Infof("Pod: %s/%s netns:%s netIF:%v", pod.Namespace, pod.Name, netnsPath, netifs)
	} else {
		klog.V(1).Infof("Pod:%s/%s %s/%s, not ready", pod.Namespace, pod.Name, hostname, pod.Spec.NodeName)
	}

	slices.SortFunc(netifs, func(a, b InterfaceInfo) int {
		return strings.Compare(a.InterfaceName, b.InterfaceName)
	})

	return &PodInfo{
		Name:          pod.Name,
		Namespace:     pod.Namespace,
		NetworkStatus: statuses,
		NetNSPath:     netnsPath,
		NodeName:      pod.Spec.NodeName,
		Interfaces:    netifs,
	}, nil
}
