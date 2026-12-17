# opa test cloud_native/policy/opa
package main_test

import rego.v1

import data.main

test_privileged_denied if {
	main.deny["container shell is privileged"] with input as {
		"kind": "Pod",
		"spec": {"containers": [{"name": "shell", "image": "busybox:1.37", "securityContext": {"privileged": true}}]},
	}
}

test_hardened_allowed if {
	count(main.deny) == 0 with input as {
		"kind": "Pod",
		"spec": {"containers": [{"name": "web", "image": "nginx:1.29", "resources": {"limits": {"memory": "64Mi"}}}]},
	}
}
