/*
Copyright 2020 The Kubernetes Authors.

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
	"flag"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/pflag"
	"github.com/telekom/multi-networkpolicy-nftables/pkg/controllers"

	nodeutil "k8s.io/component-helpers/node/util"
	"k8s.io/klog/v2"
)

const defaultSyncPeriod = 30

// Options stores option for the command
type Options struct {
	// kubeconfig is the path to a KubeConfig file.
	Kubeconfig string
	// master is used to override the kubeconfig's URL to the apiserver
	master                   string
	hostnameOverride         string
	hostPrefix               string
	containerRuntime         controllers.RuntimeKind
	containerRuntimeEndpoint string
	networkPlugins           []string
	syncPeriod               int
	acceptICMPv6             bool
	acceptICMP               bool
	allowSrcPrefixText       string
	allowDstPrefixText       string
	// healthPort is the TCP port the health HTTP server listens on (0 = disabled).
	healthPort int
	// healthBindAddress is the IP address the health HTTP server binds to.
	// Defaults to "" (all interfaces); set to "127.0.0.1" to restrict to loopback.
	healthBindAddress string
	// logLevel and logFormat set the klog verbosity and output format, see logging.go.
	logLevel        string
	logFormat       string
	tcOffloadMode   string
	tcCTMode        string
	enableTCBackend bool
	// tcDefaultDeny is the --tc-default-deny mode: none, ingress, egress or all.
	tcDefaultDeny    string
	tcCleanupOnStart bool

	// updated by command line parsing
	allowSrcPrefix []string
	allowDstPrefix []string
}

// ReconcilerConfig holds all configuration values needed to construct a NodeReconciler.
type ReconcilerConfig struct {
	Kubeconfig               string
	Master                   string
	NodeName                 string
	HostPrefix               string
	ContainerRuntimeEndpoint string
	NetworkPlugins           []string
	SyncPeriodSeconds        int
	EnableTCBackend          bool
	TCCleanupOnStart         bool
	CommonRuleConfig         controllers.CommonRuleConfig
}

// AddFlags adds command line flags into command
func (o *Options) AddFlags(fs *pflag.FlagSet) {
	klog.InitFlags(nil)
	fs.SortFlags = false
	fs.Var(&o.containerRuntime, "container-runtime", "Container runtime using for the cluster. Possible values: 'cri'. ")
	fs.StringVar(&o.containerRuntimeEndpoint, "container-runtime-endpoint", o.containerRuntimeEndpoint, "Path to cri socket.")
	fs.StringVar(&o.Kubeconfig, "kubeconfig", o.Kubeconfig, "Path to kubeconfig file with authorization information (the master location is set by the master flag).")
	fs.StringVar(&o.master, "master", o.master, "The address of the Kubernetes API server (overrides any value in kubeconfig)")
	fs.StringVar(&o.hostnameOverride, "hostname-override", o.hostnameOverride, "If non-empty, will use this string as identification instead of the actual hostname.")
	fs.StringVar(&o.hostPrefix, "host-prefix", o.hostPrefix, "If non-empty, will use this string as prefix for host filesystem.")
	fs.StringSliceVar(&o.networkPlugins, "network-plugins", []string{"macvlan"}, "List of network plugins to be be considered for network policies.")
	deprecatedIptablesStatePath := ""
	fs.StringVar(&deprecatedIptablesStatePath, "pod-iptables", "", "Deprecated: pod iptables state is no longer persisted.")
	_ = fs.MarkDeprecated("pod-iptables", "no longer used; pod iptables state is no longer persisted")
	_ = fs.MarkHidden("pod-iptables")
	fs.IntVar(&o.syncPeriod, "sync-period", defaultSyncPeriod, "sync period in seconds for reconciliation")
	fs.BoolVar(&o.acceptICMP, "accept-icmp", false, "accept all ICMP traffic")
	fs.BoolVar(&o.acceptICMPv6, "accept-icmpv6", false, "accept all ICMPv6 traffic")
	fs.StringVar(&o.allowSrcPrefixText, "allow-src-prefix", "", "Accept source IP prefix list, comma separated CIDRs (e.g. \"fe80::/10\")")
	fs.StringVar(&o.allowDstPrefixText, "allow-dst-prefix", "", "Accept destination IP prefix list, comma separated CIDRs (e.g. \"fe80::/10,ff00::/8\")")
	fs.IntVar(&o.healthPort, "health-port", 0, "TCP port for the health HTTP server (0 to disable, 1-65535 to enable).")
	fs.StringVar(&o.healthBindAddress, "health-bind-address", "", "IP address the health HTTP server binds to (empty = all interfaces, 127.0.0.1 = loopback only).")
	fs.StringVar(&o.logLevel, "log-level", "", "Log level: debug, info, warn or error (klog -v=4, 2, 0, 0). Overrides -v. If empty, -v applies.")
	fs.StringVar(&o.logFormat, "log-format", "text", "Log format: text or json.")
	fs.BoolVar(&o.enableTCBackend, "enable-tc-backend", false, "Experimental, opt-in: enforce SR-IOV VFs in switchdev mode with tc flower filters on the host VF representor (offloaded to the NIC eSwitch) instead of nftables in the pod netns. A VF that tc cannot enforce (legacy eSwitch, no representor, or --tc-ct-mode=require without SMFS) stays on nftables. When false (default) the tc backend is never used and --tc-offload-mode / --tc-ct-mode are ignored. See docs/sriov-tc-backend.md.")
	fs.StringVar(&o.tcOffloadMode, "tc-offload-mode", "hardware", "With --enable-tc-backend: 'hardware' (skip_sw: hardware-only, a filter the NIC cannot offload is rejected) or 'software' (skip_hw: kernel datapath, for testing without offload-capable hardware).")
	fs.StringVar(&o.tcCTMode, "tc-ct-mode", "require", "With --enable-tc-backend: conntrack policy on the eSwitch. 'require': use tc only where hardware CT offload is confirmed (SMFS steering, read via devlink); other VFs stay on the stateful nftables backend. 'auto': use CT where SMFS is confirmed, otherwise STATELESS tc (reply traffic is not tracked). 'off': always stateless tc.")
	fs.StringVar(&o.tcDefaultDeny, "tc-default-deny", "none", "With --enable-tc-backend: deny traffic on SR-IOV VFs enforced by the tc backend that no MultiNetworkPolicy selects. Possible values: 'none', 'ingress', 'egress', 'all'. Independent of the interfaces the nftables backend enforces.")
	fs.BoolVar(&o.tcCleanupOnStart, "tc-cleanup-on-start", false, "Without --enable-tc-backend: once at start-up, remove the tc flower filters that an earlier run with the tc backend left on VF representors (for example after it was killed). This is the only tc access of a daemon that does not enable the backend.")
	fs.AddGoFlagSet(flag.CommandLine)
}

func parseIPPrefixText(prefixText string, prefixList *[]string) error {
	if prefixText != "" {
		*prefixList = []string{}
		for _, addrRaw := range strings.Split(prefixText, ",") {
			addr := strings.TrimSpace(addrRaw)
			_, _, err := net.ParseCIDR(addr)
			if err != nil {
				return err
			}
			*prefixList = append(*prefixList, addr)
		}
	}
	return nil
}

// Validate checks several options and fill processed value
func (o *Options) Validate() error {

	if o.healthPort < 0 || o.healthPort > 65535 {
		return fmt.Errorf("health-port %d is out of range [0, 65535]", o.healthPort)
	}
	if o.healthBindAddress != "" {
		if ip := net.ParseIP(o.healthBindAddress); ip == nil {
			return fmt.Errorf("health-bind-address %q is not a valid IP address", o.healthBindAddress)
		}
	}

	if err := o.validateLogging(); err != nil {
		return err
	}

	if err := parseIPPrefixText(o.allowSrcPrefixText, &o.allowSrcPrefix); err != nil {
		return err
	}

	if err := parseIPPrefixText(o.allowDstPrefixText, &o.allowDstPrefix); err != nil {
		return err
	}
	o.containerRuntimeEndpoint = strings.TrimSpace(o.containerRuntimeEndpoint)
	if o.containerRuntimeEndpoint == "" {
		return fmt.Errorf("container-runtime-endpoint must not be empty")
	}
	if strings.Contains(o.containerRuntimeEndpoint, "://") {
		return fmt.Errorf("container-runtime-endpoint must be an absolute filesystem path, not a URL")
	}
	if !filepath.IsAbs(o.containerRuntimeEndpoint) {
		return fmt.Errorf("container-runtime-endpoint must be an absolute filesystem path")
	}
	tcDenyIngress, tcDenyEgress, err := parseDefaultDeny("tc-default-deny", o.tcDefaultDeny)
	if err != nil {
		return err
	}
	if (tcDenyIngress || tcDenyEgress) && !o.enableTCBackend {
		return fmt.Errorf("tc-default-deny %q needs --enable-tc-backend: it only covers interfaces the tc backend enforces", o.tcDefaultDeny)
	}
	return nil
}

// parseDefaultDeny parses the value of a default-deny flag into the directions
// that are denied for interfaces no policy selects. An empty value, as in an
// Options literal, means none. Every backend's default-deny flag uses it, so
// they accept the same values and fail the same way.
func parseDefaultDeny(flagName, value string) (ingress, egress bool, err error) {
	switch value {
	case "", "none":
		return false, false, nil
	case "ingress":
		return true, false, nil
	case "egress":
		return false, true, nil
	case "all":
		return true, true, nil
	}
	return false, false, fmt.Errorf("%s %q is invalid, must be one of none, ingress, egress or all", flagName, value)
}

// BuildReconcilerConfig resolves all configuration needed to build a NodeReconciler.
// It resolves hostname, parses prefix lists, and packages everything into a ReconcilerConfig.
func (o *Options) BuildReconcilerConfig() (*ReconcilerConfig, error) {
	// Set up logging first, so that a validation error is logged in the chosen format.
	if err := o.applyLogging(); err != nil {
		return nil, err
	}
	if err := o.Validate(); err != nil {
		return nil, fmt.Errorf("options validation: %w", err)
	}

	hostname, err := nodeutil.GetHostname(o.hostnameOverride)
	if err != nil {
		return nil, fmt.Errorf("get hostname: %w", err)
	}

	return &ReconcilerConfig{
		Kubeconfig:               o.Kubeconfig,
		Master:                   o.master,
		NodeName:                 hostname,
		HostPrefix:               o.hostPrefix,
		ContainerRuntimeEndpoint: o.containerRuntimeEndpoint,
		NetworkPlugins:           o.networkPlugins,
		SyncPeriodSeconds:        o.syncPeriod,
		EnableTCBackend:          o.enableTCBackend,
		TCCleanupOnStart:         o.tcCleanupOnStart,
		CommonRuleConfig: controllers.CommonRuleConfig{
			AcceptICMP:     o.acceptICMP,
			AcceptICMPv6:   o.acceptICMPv6,
			AllowSrcPrefix: o.allowSrcPrefix,
			AllowDstPrefix: o.allowDstPrefix,
			TCOffloadMode:  o.tcOffloadMode,
			CTMode:         o.tcCTMode,
			// Validate has accepted the value.
			TCDefaultDenyIngress: o.tcDefaultDeny == "ingress" || o.tcDefaultDeny == "all",
			TCDefaultDenyEgress:  o.tcDefaultDeny == "egress" || o.tcDefaultDeny == "all",
		},
	}, nil
}

// NewOptions initializes Options
func NewOptions() *Options {
	return &Options{
		containerRuntime: controllers.Cri,
	}
}

// HealthEnabled reports whether the health HTTP server should be started
// (i.e. --health-port was set to a non-zero value).
func (o *Options) HealthEnabled() bool {
	return o.healthPort != 0
}

// HealthAddr returns the address the health HTTP server should bind to, in
// "host:port" form suitable for net.Listen. Only meaningful when
// HealthEnabled() is true.
func (o *Options) HealthAddr() string {
	return net.JoinHostPort(o.healthBindAddress, strconv.Itoa(o.healthPort))
}
