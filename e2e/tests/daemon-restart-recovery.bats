#!/usr/bin/env bats

# Note:
# These test cases verify that the nft rules stay in the pods when the
# multi-networkpolicy DaemonSet restarts or stops, and that the next start
# follows policies changed or deleted in the meantime. The removal with
# --cleanup-on-shutdown is tested by the "disable" cases of the other files.

DS=daemonset/multi-networkpolicy-ds-amd64

# ruleset prints all of pod-server with handles and without counters: a rule
# that was removed and added again has another handle.
ruleset() {
	kubectl -n test-daemon-restart exec pod-server -- nft -a -s list ruleset
}

# policy_rules prints the policy rules of pod-server in their order.
policy_rules() {
	kubectl -n test-daemon-restart exec pod-server -- nft -s list ruleset | grep -E 'comment "(policy:|drop-remaining)'
}

table_handle() {
	kubectl -n test-daemon-restart exec pod-server -- nft -a list table inet multi-networkpolicy-filter |
		sed -n 's/^table .*# handle \([0-9]*\).*/\1/p'
}

# wait_for_new_tables waits until the first apply of a new daemon, which
# creates the tables again. $1 is the table handle before.
wait_for_new_tables() {
	local handle attempts=0
	while [ $attempts -lt 90 ]; do
		handle=$(table_handle)
		if [ -n "$handle" ] && [ "$handle" != "$1" ]; then
			return 0
		fi
		sleep 1
		attempts=$((attempts + 1))
	done
	return 1
}

stop_daemon() {
	kubectl -n kube-system patch "$DS" -p '{"spec": {"template": {"spec": {"nodeSelector": {"non-existing": "true"}}}}}'
	kubectl -n kube-system wait --for=delete -l app=multi-networkpolicy pod --timeout=${kubewait_timeout}
}

start_daemon() {
	kubectl -n kube-system patch "$DS" --type json -p='[{"op": "remove", "path": "/spec/template/spec/nodeSelector/non-existing"}]'
	kubectl -n kube-system rollout status "$DS" --timeout=${kubewait_timeout}
}

setup_file() {
	cd $BATS_TEST_DIRNAME
	load "common"
	export MANIFEST_FILE="daemon-restart-recovery.yml"

	# the e2e manifest sets --cleanup-on-shutdown, this file tests the default
	local index
	index=$(kubectl -n kube-system get "$DS" -o json | jq '.spec.template.spec.containers[0].args | index("--cleanup-on-shutdown")')
	kubectl -n kube-system patch "$DS" --type json \
		-p="[{\"op\": \"remove\", \"path\": \"/spec/template/spec/containers/0/args/${index}\"}]"
	kubectl -n kube-system rollout status "$DS" --timeout=${kubewait_timeout}

	# create test manifests
	kubectl apply --wait --timeout=${kubewait_timeout} -f "${MANIFEST_FILE}"

	# verify all pods are available
	kubectl -n test-daemon-restart wait --for=condition=ready -l app=test-daemon-restart pod --timeout=${kubewait_timeout}

	# wait for nft rules to be programmed by the daemon
	wait_for_nft_rule "test-daemon-restart" "pod-server" "test-multinetwork-policy-daemon-restart-1"

	# wait for policy enforcement to be active: client-b must be blocked before proceeding
	local server_net1
	server_net1=$(get_net1_ip "test-daemon-restart" "pod-server")
	wait_for_connectivity_blocked "test-daemon-restart" "pod-client-b" "$server_net1" "5555"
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

@test "daemon-restart check nft rules exist before restart" {
	# pod-server should have nft rules for the ingress policy
	run kubectl -n test-daemon-restart exec pod-server -- sh -c "nft list ruleset | grep test-multinetwork-policy-daemon-restart-1"
	[ "$status" -eq "0" ]
	# client pods should NOT have rules (policy targets pod-server only)
	run kubectl -n test-daemon-restart exec pod-client-a -- sh -c "nft list ruleset | grep test-multinetwork-policy-daemon-restart-1"
	[ "$status" -eq "1" ]
	run kubectl -n test-daemon-restart exec pod-client-b -- sh -c "nft list ruleset | grep test-multinetwork-policy-daemon-restart-1"
	[ "$status" -eq "1" ]
}

@test "daemon-restart check client-a -> server allowed before restart" {
	# nc should succeed from client-a to server (allowed by policy)
	retry_until_success 10 kubectl -n test-daemon-restart exec pod-client-a -- sh -c "echo x | nc -w 1 ${server_net1} 5555"
}

@test "daemon-restart check client-b -> server blocked before restart" {
	# nc should NOT succeed from client-b to server (not allowed by policy)
	run retry_until_deny 30 kubectl -n test-daemon-restart exec pod-client-b -- sh -c "echo x | nc -w 1 ${server_net1} 5555"
	[ "$status" -eq 0 ]
}

@test "daemon-restart restart DaemonSet and verify nft rules are kept" {
	before=$(policy_rules)
	handle=$(table_handle)
	[ -n "$before" ]
	[ -n "$handle" ]

	# client-b tries to connect during the whole restart
	kubectl -n test-daemon-restart exec pod-client-b -- sh -c \
		"rm -f /tmp/stop; while [ ! -e /tmp/stop ]; do echo x | nc -w 1 ${server_net1} 5555 && echo connected; done; echo end" \
		>"$BATS_TEST_TMPDIR/connects" 3>&- &
	probe=$!

	kubectl -n kube-system rollout restart "$DS"
	kubectl -n kube-system rollout status "$DS" --timeout=${kubewait_timeout}
	wait_for_new_tables "$handle"

	kubectl -n test-daemon-restart exec pod-client-b -- touch /tmp/stop
	wait "$probe"
	[ "$(cat "$BATS_TEST_TMPDIR/connects")" = "end" ]
	diff <(echo "$before") <(policy_rules)
}

@test "daemon-restart check client-a -> server still allowed after restart" {
	# policy enforcement must survive daemon restart
	retry_until_success 10 kubectl -n test-daemon-restart exec pod-client-a -- sh -c "echo x | nc -w 1 ${server_net1} 5555"
}

@test "daemon-restart check client-b -> server still blocked after restart" {
	# blocks must remain in place after daemon restart
	run retry_until_deny 30 kubectl -n test-daemon-restart exec pod-client-b -- sh -c "echo x | nc -w 1 ${server_net1} 5555"
	[ "$status" -eq 0 ]
}

@test "daemon-restart rules stay while the daemon is stopped and a changed policy applies at the start" {
	before=$(ruleset)
	handle=$(table_handle)
	stop_daemon
	diff <(echo "$before") <(ruleset)

	kubectl -n test-daemon-restart patch multi-networkpolicies test-multinetwork-policy-daemon-restart-1 --type json \
		-p='[{"op": "replace", "path": "/spec/ingress/0/from/0/podSelector/matchLabels/name", "value": "pod-client-b"}]'
	start_daemon
	wait_for_new_tables "$handle"
	retry_until_success 10 kubectl -n test-daemon-restart exec pod-client-b -- sh -c "echo x | nc -w 1 ${server_net1} 5555"
	wait_for_connectivity_blocked "test-daemon-restart" "pod-client-a" "$server_net1" "5555"
}

@test "daemon-restart the rules of a policy deleted while the daemon is stopped go away at the start" {
	stop_daemon
	kubectl -n test-daemon-restart delete multi-networkpolicies test-multinetwork-policy-daemon-restart-1
	run kubectl -n test-daemon-restart exec pod-client-a -- sh -c "echo x | nc -w 1 ${server_net1} 5555"
	[ "$status" -ne 0 ]

	start_daemon
	wait_for_nft_rule_absent "test-daemon-restart" "pod-server" "test-multinetwork-policy-daemon-restart-1"
	retry_until_success 10 kubectl -n test-daemon-restart exec pod-client-a -- sh -c "echo x | nc -w 1 ${server_net1} 5555"
}
