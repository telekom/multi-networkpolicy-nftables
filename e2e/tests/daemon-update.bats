#!/usr/bin/env bats

# Note:
# These test cases update the DaemonSet from v0.4.1 to this build, change the
# networks that are handled, and run the commands of docs/configurations.md.

DS=daemonset/multi-networkpolicy-ds-amd64
OLD_MANIFEST=https://raw.githubusercontent.com/telekom/multi-networkpolicy-nftables/v0.4.1/e2e/multi-network-policy-nftables-e2e.yml
OLD_IMAGE=ghcr.io/telekom/multi-networkpolicy-nftables:v0.4.1

# deploy_daemon deploys this build without --cleanup-on-shutdown.
# $1 is the value of --network-plugins.
deploy_daemon() {
	sed -e '/--cleanup-on-shutdown/d' -e "s/--network-plugins=.*/--network-plugins=$1/" \
		../multi-network-policy-nftables-e2e.yml | kubectl apply -f -
	kubectl -n kube-system rollout status "$DS" --timeout=${kubewait_timeout}
}

# ruleset prints all of pod-server with handles and without counters.
ruleset() {
	kubectl -n test-daemon-restart exec pod-server -- nft -a -s list ruleset
}

# skipped succeeds when the running daemon found no handled network in pod-server.
skipped() {
	local node daemon
	node=$(kubectl -n test-daemon-restart get pod pod-server -o jsonpath='{.spec.nodeName}')
	daemon=$(kubectl -n kube-system get pod -l app=multi-networkpolicy --field-selector "spec.nodeName=$node" -o name)
	kubectl -n kube-system logs "$daemon" | grep "pod test-daemon-restart/pod-server has no relevant interfaces" >/dev/null
}

# nodes_with_tables prints the network namespaces that have tables, with the
# check of docs/configurations.md.
nodes_with_tables() {
	local node
	for node in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
		docker exec "$node" sh -c 'command -v nsenter && command -v nft && command -v crictl' >/dev/null || return 1
		docker exec "$node" sh -c 'for ns in /var/run/netns/*; do
  nsenter --net="$ns" nft list tables | grep -q multi-networkpolicy- && echo "$ns"
done; true'
	done
}

setup_file() {
	cd $BATS_TEST_DIRNAME
	load "common"
	export MANIFEST_FILE="daemon-restart-recovery.yml"

	curl -fsSL "$OLD_MANIFEST" | sed "s#image: .*#image: ${OLD_IMAGE}#" | kubectl apply -f -
	kubectl -n kube-system rollout status "$DS" --timeout=${kubewait_timeout}
	kubectl -n kube-system get "$DS" -o jsonpath='{.spec.template.spec.containers[0].image}' | grep -x "$OLD_IMAGE"

	kubectl apply --wait --timeout=${kubewait_timeout} -f "${MANIFEST_FILE}"
	kubectl -n test-daemon-restart wait --for=condition=ready -l app=test-daemon-restart pod --timeout=${kubewait_timeout}
	wait_for_nft_rule "test-daemon-restart" "pod-server" "test-multinetwork-policy-daemon-restart-1" 90
	wait_for_connectivity_blocked "test-daemon-restart" "pod-client-b" "$(get_net1_ip "test-daemon-restart" "pod-server")" "5555"
}

setup() {
	cd $BATS_TEST_DIRNAME
	load "common"
	server_net1=$(wait_for_net1_ip "test-daemon-restart" "pod-server")
}

teardown_file() {
	teardown_file_common
	kubectl apply -f ../multi-network-policy-nftables-e2e.yml
	kubectl -n kube-system rollout status "$DS" --timeout=${kubewait_timeout}
}

@test "daemon-update rules are missing only from the stop of v0.4.1 to the first apply" {
	run retry_until_success 10 kubectl -n test-daemon-restart exec pod-client-a -- sh -c "echo x | nc -w 1 ${server_net1} 5555"
	[ "$status" -eq 0 ]

	# The number of policy rules in the old and the new table, each time it
	# changes: "<start of the listing before> <end of this listing> <old> <new>".
	# All times are in microseconds and come from the clock of the host.
	kubectl -n test-daemon-restart exec pod-server -- bash -c '
		count() { nft list table inet "$1" 2>/dev/null | grep -cE "comment \"(policy:|drop-remaining)"; }
		while [ ! -e /tmp/stop ]; do
			t=$(date +%s%6N)
			rules="$(count filter) $(count multi-networkpolicy-filter)"
			[ "$rules" = "$last" ] || echo "${before:-$t} $(date +%s%6N) $rules"
			last=$rules before=$t
			sleep 0.02
		done' >"$BATS_TEST_TMPDIR/rules" 3>&- &
	rules=$!

	# client-b starts a new connection every 0.1 s: "<start> connected <end>"
	kubectl -n test-daemon-restart exec pod-client-b -- sh -c \
		"n=0; rm -f /tmp/stop; while [ ! -e /tmp/stop ]; do (t=\$(date +%s%6N); echo x | nc -w 1 ${server_net1} 5555 2>/dev/null && echo \$t connected \$(date +%s%6N)) & n=\$((n + 1)); sleep 0.1; done; wait; echo tries \$n" \
		>"$BATS_TEST_TMPDIR/connects" 3>&- &
	probe=$!
	sleep 3

	deploy_daemon macvlan,bond,ipvlan
	wait_for_nft_rule "test-daemon-restart" "pod-server" "table inet multi-networkpolicy-filter" 90
	sleep 5

	kubectl -n test-daemon-restart exec pod-client-b -- touch /tmp/stop
	kubectl -n test-daemon-restart exec pod-server -- touch /tmp/stop
	wait "$probe"
	wait "$rules"

	# start of the new container
	node=$(kubectl -n test-daemon-restart get pod pod-server -o jsonpath='{.spec.nodeName}')
	id=$(kubectl -n kube-system get pod -l app=multi-networkpolicy --field-selector "spec.nodeName=$node" \
		-o jsonpath='{.items[0].status.containerStatuses[0].containerID}')
	started=$(date -d "$(docker exec "$node" crictl inspect --output go-template --template '{{.status.startedAt}}' "${id#containerd://}")" +%s%6N)

	# from the last listing with all old rules to the first one with all new rules
	read -r open gone closed <<<"$(awk '{ from[NR] = $1; to[NR] = $2; old[NR] = $3; new[NR] = $4 }
		END { for (i = 1; i <= NR; i++) {
			if (new[NR] > 0 && new[i] == new[NR]) { if (open) print open, gone, to[i]; exit }
			if (old[i] == old[1]) open = ""; else if (!open) { open = from[i]; gone = to[i] }
		} }' "$BATS_TEST_TMPDIR/rules")"
	outside=$(awk -v open="$open" -v closed="$closed" '$2 == "connected" && ($3 < open || $1 > closed)' "$BATS_TEST_TMPDIR/connects")

	# only shown if the test fails
	echo "new container started: $started, rules missing: ${open:-not measured} to ${closed:-not measured}"
	echo "listings:"
	cat "$BATS_TEST_TMPDIR/rules"
	echo "connections at another time:"
	echo "$outside" | head -20

	grep -E '^tries [1-9][0-9]+$' "$BATS_TEST_TMPDIR/connects"
	[ -n "$open" ]
	[ -n "$closed" ]
	# v0.4.1 removed its rules itself, this build had not started yet
	[ "$gone" -lt "$started" ]
	[ -z "$outside" ]
	# the part of this build: from its start to the first apply, at most 5 s
	[ "$started" -lt "$closed" ]
	[ $((closed - started)) -le 5000000 ]
	echo "# rules missing for $(((closed - open) / 1000)) ms, $(((closed - started) / 1000)) ms of it after the new container started" >&3
}

@test "daemon-update an allowed client works after the update from v0.4.1" {
	retry_until_success 10 kubectl -n test-daemon-restart exec pod-client-a -- sh -c "echo x | nc -w 1 ${server_net1} 5555"
}

@test "daemon-update the objects of v0.4.1 are gone after the update" {
	# the tables and base chains can belong to others, they stay without rules
	left=$(ruleset | sed -n '/^table inet \(filter\|nat\) /,/^}/p' |
		grep -vE '^table |^}|^[[:space:]]*(chain (input|output|prerouting) \{.*|type .* hook .*|\})?$' || true)
	echo "$left"
	[ -z "$left" ]
}

@test "daemon-update the tables stay when the networks annotation is removed" {
	before=$(ruleset)
	kubectl -n test-daemon-restart annotate pod pod-server k8s.v1.cni.cncf.io/networks-
	retry_until_success 30 skipped
	sleep 2
	diff <(echo "$before") <(ruleset)

	# the same for a daemon that has not seen the pod before
	kubectl -n kube-system rollout restart "$DS"
	kubectl -n kube-system rollout status "$DS" --timeout=${kubewait_timeout}
	retry_until_success 30 skipped
	sleep 2
	diff <(echo "$before") <(ruleset)

	kubectl -n test-daemon-restart annotate pod pod-server k8s.v1.cni.cncf.io/networks=default/macvlan1-daemon-restart
}

@test "daemon-update the tables go away when --network-plugins no longer has the network" {
	ruleset | grep "table inet multi-networkpolicy-filter"
	deploy_daemon ipvlan
	wait_for_nft_rule_absent "test-daemon-restart" "pod-server" "table inet multi-networkpolicy"
	retry_until_success 10 kubectl -n test-daemon-restart exec pod-client-b -- sh -c "echo x | nc -w 1 ${server_net1} 5555"

	deploy_daemon macvlan,bond,ipvlan
	wait_for_nft_rule "test-daemon-restart" "pod-server" "table inet multi-networkpolicy-filter" 90
	wait_for_connectivity_blocked "test-daemon-restart" "pod-client-b" "$server_net1" "5555"
}

@test "daemon-update the documented commands remove the tables of one pod" {
	# without --cleanup-on-shutdown the tables stay
	kubectl -n kube-system delete daemonset multi-networkpolicy-ds-amd64 --cascade=foreground
	before=$(nodes_with_tables)
	[ -n "$before" ]

	node=$(kubectl -n test-daemon-restart get pod pod-server -o jsonpath='{.spec.nodeName}')
	id=$(kubectl -n test-daemon-restart get pod pod-server -o jsonpath='{.status.containerStatuses[0].containerID}')
	docker exec "$node" bash -ec "
pid=\$(crictl inspect --output go-template --template '{{.info.pid}}' ${id#containerd://})
nsenter --net=/proc/\$pid/ns/net nft delete table inet multi-networkpolicy-filter
nsenter --net=/proc/\$pid/ns/net nft delete table inet multi-networkpolicy-nat
"
	run ruleset
	[ "$status" -eq 0 ]
	[[ "$output" != *multi-networkpolicy-* ]]
	[ "$(nodes_with_tables | wc -l)" -eq "$(($(echo "$before" | wc -l) - 1))" ]
}

@test "daemon-update the documented uninstall removes the tables of all pods" {
	deploy_daemon macvlan,bond,ipvlan
	wait_for_nft_rule "test-daemon-restart" "pod-server" "table inet multi-networkpolicy-filter" 90

	kubectl -n kube-system patch daemonset multi-networkpolicy-ds-amd64 --type json \
		-p '[{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": "--cleanup-on-shutdown"}]'
	kubectl -n kube-system rollout status daemonset multi-networkpolicy-ds-amd64
	kubectl -n kube-system delete daemonset multi-networkpolicy-ds-amd64 --cascade=foreground

	left=$(nodes_with_tables)
	echo "$left"
	[ -z "$left" ]
}
