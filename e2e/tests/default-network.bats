#!/usr/bin/env bats

# Note:
# These test cases cover pods whose primary network is a net-attach-def selected
# with the Multus "v1.multus-cni.io/default-network" annotation, given without a
# namespace. Multus resolves it in kube-system, so the policy for eth0 uses
# "kube-system/macvlan-defnet". The pods also have a secondary network (net1)
# with its own policy, which must be enforced independently.
# The e2e DaemonSet sets --enable-default-network-filtering; without it eth0
# is not policed.

setup_file() {
	cd $BATS_TEST_DIRNAME
	load "common"
	export MANIFEST_FILE="default-network.yml"

	ensure_daemonset_running
	kubectl apply --wait --timeout=${kubewait_timeout} -f "${MANIFEST_FILE}"
	kubectl -n test-default-network wait --for=condition=ready -l app=test-default-network pod --timeout=${kubewait_timeout}
	# Precondition: Multus resolved the unqualified default network in kube-system.
	kubectl -n test-default-network get pod pod-server \
		-o jsonpath='{.metadata.annotations.k8s\.v1\.cni\.cncf\.io/network-status}' |
		grep -q '"kube-system/macvlan-defnet"'
	wait_for_nft_rules "test-default-network" "pod-server" "testnetwork-policy-defnet-1"
	wait_for_nft_rules "test-default-network" "pod-server" "testnetwork-policy-defnet-2"
}

setup() {
	cd $BATS_TEST_DIRNAME
	load "common"
}

teardown_file() {
	teardown_file_common
}

@test "both interfaces are policed" {
	run kubectl -n test-default-network exec pod-server -- \
		nft list set inet multi-networkpolicy-filter pod_interfaces
	[ "$status" -eq "0" ]
	echo "$output" | grep -q 'eth0'
	echo "$output" | grep -q 'net1'
}

@test "rules are only generated for the policy target" {
	run kubectl -n test-default-network exec pod-client-a -- sh -c "nft list ruleset | grep testnetwork-policy-defnet"
	[ "$status" -eq "1" ]
}

@test "default network: allowed client reaches the server" {
	run retry_until_allow 30 kubectl -n test-default-network exec pod-client-a -- \
		sh -c "echo x | nc -w 1 2.2.42.1 5555"
	[ "$status" -eq "0" ]
}

@test "default network: denied client is blocked" {
	run retry_until_deny 30 kubectl -n test-default-network exec pod-client-b -- \
		sh -c "echo x | nc -w 1 2.2.42.1 5555"
	[ "$status" -eq "0" ]
}

@test "secondary network: allowed client reaches the server" {
	run retry_until_allow 30 kubectl -n test-default-network exec pod-client-b -- \
		sh -c "echo x | nc -w 1 2.2.43.1 5555"
	[ "$status" -eq "0" ]
}

@test "secondary network: denied client is blocked" {
	run retry_until_deny 30 kubectl -n test-default-network exec pod-client-a -- \
		sh -c "echo x | nc -w 1 2.2.43.1 5555"
	[ "$status" -eq "0" ]
}
