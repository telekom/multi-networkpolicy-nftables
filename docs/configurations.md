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

#### Restart, update and removal

When the controller stops, its nftables tables stay in the pods. At the first
apply to a pod after the start, the controller replaces its tables with new ones
in one nftables transaction. This also covers policies that were changed or
deleted while the controller was stopped. A pod whose networks are no longer
handled, for example after a change of `--network-plugins`, loses its tables.
If the networks of a pod are not known, for example because its `networks`
annotation was removed, the tables stay.

v0.4.1 removes its rules when it stops. During the update from v0.4.1, the rules
are missing until the first apply of the new controller.

The controller needs the API server at the start. Until it can reach it, the
tables stay as they are, and changes of pods and policies have no effect yet.

##### Uninstall

Set `--cleanup-on-shutdown` first. The controller then removes its tables from
all pods of the node when it stops:

```
kubectl -n kube-system patch daemonset multi-networkpolicy-ds-amd64 --type json \
  -p '[{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": "--cleanup-on-shutdown"}]'
kubectl -n kube-system rollout status daemonset multi-networkpolicy-ds-amd64
kubectl -n kube-system delete daemonset multi-networkpolicy-ds-amd64 --cascade=foreground
kubectl delete -f deploy.yml --ignore-not-found
```

Delete the DaemonSet first and wait for its pods: the removal reads the pods from
the API server and needs the ServiceAccount and the ClusterRole.

The removal runs only on nodes where the controller runs and can reach the API
server and the container runtime. On a node that is not ready, the tables stay
until the pods are deleted. The same applies to all nodes if the DaemonSet is
deleted without the flag. Afterwards, check each node as root
(needs `nsenter` and `nft`):

```
for ns in /var/run/netns/*; do
  nsenter --net="$ns" nft list tables | grep -q multi-networkpolicy- && echo "$ns"
done
```

Do not leave the flag set in normal operation: each restart and each update then
removes the rules until the new controller has started.

##### Downgrade to v0.4.1

v0.4.1 uses other tables (`filter` and `nat`) and does not know the tables of
later versions. If they stay, both apply, and v0.4.1 never updates them. Set
`--cleanup-on-shutdown` and wait for the rollout as above. Then change the image
and remove the flag in the same step, because v0.4.1 does not start with a flag
that it does not know.

##### Rules of a pod are not updated

An entry of a policy that is not valid, for example with a named port, allows
nothing. The other entries and policies still apply, and the controller logs
`failed to apply rules for <namespace>/<pod>`.

After a change of the networks of a policy, a restart of the controller builds
the rules again.

If the controller cannot read the networks of a pod, for example because its
NetworkAttachmentDefinition was deleted, the last rules of this pod stay. The
controller logs `failed to get pod info for <namespace>/<pod>`, and a restart
does not change this. Create the NetworkAttachmentDefinition again, delete the
pod, or remove the tables by hand, as root on the node (needs `crictl`,
`nsenter` and `nft`):

```
pid=$(crictl inspect --output go-template --template '{{.info.pid}}' <container ID>)
nsenter --net=/proc/$pid/ns/net nft delete table inet multi-networkpolicy-filter
nsenter --net=/proc/$pid/ns/net nft delete table inet multi-networkpolicy-nat
```

After this, no policy applies to the pod until the controller can read its networks again.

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

The lines of the shutdown cleanup (`cleanup:` and `flush-cleanup`, only with
`--cleanup-on-shutdown`) go through klog like all others, so they follow the format and the verbosity.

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
