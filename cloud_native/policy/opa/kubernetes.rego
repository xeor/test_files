# conftest test --policy cloud_native/policy/opa cloud_native/kubernetes/insecure/pod_privileged.yaml
package main

import rego.v1

containers contains container if {
	input.kind == "Pod"
	some container in input.spec.containers
}

containers contains container if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
	some container in input.spec.template.spec.containers
}

deny contains msg if {
	some container in containers
	container.securityContext.privileged
	msg := sprintf("container %s is privileged", [container.name])
}

deny contains msg if {
	some container in containers
	endswith(container.image, ":latest")
	msg := sprintf("container %s uses the latest tag", [container.name])
}

deny contains msg if {
	input.spec.hostNetwork
	msg := "hostNetwork is not allowed"
}

deny contains msg if {
	some volume in input.spec.volumes
	volume.hostPath
	msg := sprintf("hostPath volume %s is not allowed", [volume.name])
}

warn contains msg if {
	some container in containers
	not container.resources.limits.memory
	msg := sprintf("container %s has no memory limit", [container.name])
}
