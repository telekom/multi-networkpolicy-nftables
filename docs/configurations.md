## Multi-networkpolicy-nftables Configurations


### Command Line Options

Most command line options have description in help, so please execute with `--help` to see the option.

```
$ ./multi-networkpolicy-nftables --help
```

### Advanced Options

#### Node identity

The configured hostname must match the Kubernetes Node name exactly, including
any domain suffix. Set `--hostname-override` to that name when the operating
system hostname differs.
Nodes with the same short hostname in different domains are distinct.
Only pods scheduled to the exact local node are resolved through the local CRI
socket; remote pod interfaces remain available for peer selection.

#### Host paths used by the DaemonSet

The sample DaemonSet mounts the host filesystem at `/host`. Keep the
controller flag aligned with that mount:

```
--host-prefix=/host
```

If a cluster uses a CRI socket other than the default shown in `deploy.yml`,
set `--container-runtime-endpoint` to the absolute host socket path. Do not use
a `unix://` URL here; the controller adds the CRI transport internally.

`deploy.yml` is generated from `config/manager/overlays/default`. The e2e
install manifest is generated from the same base plus
`config/manager/overlays/e2e`, so host paths, RBAC, and shared mounts remain
aligned between normal deployments and tests.

#### Logging

The controller logs through klog to stderr. Two flags set the level and the
format:

| Flag | Values | Default |
|---|---|---|
| `--log-level` | `debug`, `info`, `warn`, `error` | empty: `-v` applies (default `0`) |
| `--log-format` | `text`, `json` | `text` |

Any other value is rejected at start-up. `--log-level` sets the klog verbosity
and overrides `-v`:

| `--log-level` | klog | Adds |
|---|---|---|
| `error` | `-v=0` | errors, warnings, start-up and other unconditional lines |
| `warn` | `-v=0` | the same as `error` |
| `info` | `-v=2` | `-v=1` and `-v=2` lines: pods found on the node, removal of legacy rules |
| `debug` | `-v=4` | `-v=3` and `-v=4` lines: rule generation per pod, pods without relevant interfaces |

klog has no level that hides its unconditional info lines, so `warn` and
`error` behave the same. Lines at `-v=5` and higher (network namespaces, interfaces, generated
nftables rules) need `-v` and no `--log-level`. Without either flag the controller logs as
before, at `-v=0`.

`--log-format=text` is the klog text format. `--log-format=json` writes one
JSON object per line through the standard library `log/slog` handler:

```
{"time":"2026-11-17T19:34:21.95Z","level":"INFO","msg":"Starting manager for node node-1"}
```

In JSON, `level` is `ERROR` or `INFO`; klog warnings are written as `INFO`.
A line at `-v=n` has the slog level `-n`, which slog writes as `DEBUG+2` for
`n=2`, `DEBUG` for `n=4` and `DEBUG-4` for `n=8`. Filtering by verbosity
happens in klog before the handler, as with text.

In JSON mode an invalid option or a start-up failure is logged once as
JSON (`Execute failed: ...`), without cobra's text usage. Only a flag that
cannot be parsed at all, for example an unknown flag, is still reported by
cobra as text with the usage, because it happens before the format is set.

The lines of the shutdown cleanup (`cleanup:` and `flush-cleanup`) go through klog
like all others, so they follow the format and the verbosity.

#### Compatibility notes

Pod iptables state is no longer persisted. The old `--pod-iptables` flag is
still accepted as a hidden, deprecated no-op so older manifests do not fail at
startup while they are being migrated.

File-mounted custom rule ConfigMaps are not used by the nftables controller.
Use the command line options below for supported exceptional traffic handling.

#### Add exceptional IP prefix address to accept

Some networks may require accepting traffic from/to specific address prefixes for the network, such as multicast address (all routers multicast address, link-local address and so on). You can configure `--allow-src-prefix` and `--allow-dst-prefix` to specify which prefix should be accepted (even though network policy does not have it). Both options accept a comma-separated CIDR list.

```
--allow-src-prefix=fe80::/10
--allow-dst-prefix=fe80::/10,ff00::/8
```

#### Pods using a net-attach-def as their primary network

Multus can replace a pod's primary network with a NetworkAttachmentDefinition via
the `v1.multus-cni.io/default-network` annotation. Such pods may have no
`k8s.v1.cni.cncf.io/networks` annotation, and their net-attach-def backed
interface is `eth0` rather than `net1`. By default the daemon does not police
that interface. To police it, start the daemon with:

```
--enable-default-network-filtering
```

The flag is off by default because it changes what existing policies isolate,
see "Isolation covers `eth0`" below.
Without the flag, the primary interface is only policed in one case, as in
earlier versions: when the pod also lists the same net-attach-def in
`k8s.v1.cni.cncf.io/networks`.

The daemon uses the net-attach-def that Multus recorded for the primary
interface in the pod's `k8s.v1.cni.cncf.io/network-status` annotation (the
entry with `"default": true`), so it always matches what Multus attached.

Multus resolves an unqualified name in this annotation in its own namespace
(`multusNamespace` in the Multus configuration, default `kube-system`), not in
the pod's namespace. For example, a pod in `ns-a` annotated with
`v1.multus-cni.io/default-network: macvlan-net` is attached to
`kube-system/macvlan-net`, and a policy for its primary interface needs:

```
k8s.v1.cni.cncf.io/policy-for: kube-system/macvlan-net
```

`policy-for: macvlan-net` in `ns-a` would mean `ns-a/macvlan-net` and does not
match. Qualify the annotation (`<namespace>/<name>`) to use a net-attach-def from
another namespace.

As with secondary networks, the plugin type of the net-attach-def must be listed in
`--network-plugins` (default: `macvlan`), so a pod whose default network uses a
plugin outside that list keeps its primary interface unfiltered.
The cluster default network itself (Multus `clusterNetwork`) is not policed for
pods without the annotation, even when it is a net-attach-def.

If the net-attach-def can no longer be read (deleted, or its CNI config no
longer parses), the daemon logs the error and keeps using the plugin type it
last read, so a policed `eth0` stays policed. A daemon that has not read the
net-attach-def since it started cannot know the plugin type: it logs the error
and leaves only the primary interface unfiltered until the net-attach-def is
back. The pod's secondary networks are policed in both cases.

##### Isolation covers `eth0`

Once policed, the primary interface is treated like a secondary one: a pod
selected by a MultiNetworkPolicy for one of its networks drops unmatched
traffic in that direction on all of its policed interfaces. Before enabling the
flag, check pods whose default network uses a plugin in `--network-plugins` and
that are selected by policies for their secondary networks: their `eth0` is
then isolated in the same direction. Allow what such pods still need on `eth0`,
such as DNS and other cluster traffic, in a policy for the default network.

#### Sandboxed runtimes that L3-forward pod traffic (e.g. Kata Containers)

By default the controller filters traffic in the pod network namespace on the
`input` and `output` hooks, which is where traffic terminates for regular
runtimes such as runc.

With sandboxed runtimes the workload runs inside a VM, so traffic is not
delivered locally in the pod network namespace but passed on to a VM-side
device. For Kata Containers with `internetworking_model = "l3forwarding"` the
packets are L3-routed between the CNI interface and the VM-side device inside
the pod network namespace, i.e. they traverse the `forward` hook and never
`input`/`output`. Enable the `forward` hook on such nodes:

```
--enable-forward-filtering
```

Kata offers `l3forwarding` only in its Rust runtime (`runtime-rs`), where it is
experimental, IPv4 only and limited to a single network interface per pod
network namespace. The Go runtime supports `macvtap`, `tcfilter` and `none`
only, so the flag has no effect on its pods.

Because of the single interface, a Kata `l3forwarding` pod has no secondary
networks: the interface to police is its primary one. Attach it from a
net-attach-def with the `v1.multus-cni.io/default-network` annotation and
enable both flags, see "Pods using a net-attach-def as their primary network"
above:

```
--enable-default-network-filtering
--enable-forward-filtering
```

The e2e suite has no Kata runtime. It covers the two flags separately: the
`forward` hook with a pod that routes between two networks, and the primary
interface with regular pods.

With the flag enabled, two additional base chains on the `forward` hook are
created in the pod's `multi-networkpolicy-filter` table: `forward-ingress` and,
evaluated after it, `forward-egress`. Direction is classified with the same
pod interface set used by `input`/`output`: a packet entering the namespace on a
pod interface is treated as ingress, a packet leaving the namespace on a pod
interface as egress. Policy, peer, port and conntrack handling are identical to
the default path, since the `forward` hook is a regular netfilter hook with
working connection tracking.

Notes:

* The flag is off by default and has no effect on pods that do not route
  between their interfaces, which covers regular runc pods. It is safe to leave
  it disabled on nodes without sandboxed runtimes. The flag applies to the
  whole DaemonSet. After a restart with the flag off, the `forward-ingress`
  and `forward-egress` chains are gone from every pod.
* Enable it only on nodes that actually L3-forward pod traffic. On a node with
  multi-homed pods that route between their own interfaces, enabling it makes
  that routed traffic subject to network policies as well, which may drop
  traffic that was previously unfiltered.
* A packet that enters and leaves on pod interfaces, as in such a routing pod,
  must pass both ingress policy on the interface it enters and egress policy on
  the interface it leaves. `--allow-src-prefix` exempts it from ingress policy
  only and `--allow-dst-prefix` from egress policy only, as on `input` and
  `output`.
* Kata's `tcfilter` networking model is **not** supported: TC `mirred redirect`
  takes the packet before netfilter, so no nftables hook in the pod network
  namespace sees the traffic.
