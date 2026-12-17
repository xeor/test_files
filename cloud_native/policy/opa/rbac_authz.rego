# Plain OPA authorization: opa eval -d rbac_authz.rego -i input.json 'data.authz.allow'
package authz

import rego.v1

default allow := false

roles := {
	"alice": ["admin"],
	"bob": ["viewer"],
}

permissions := {
	"admin": [{"action": "read"}, {"action": "write"}, {"action": "delete"}],
	"viewer": [{"action": "read"}],
}

allow if {
	some role in roles[input.user]
	some permission in permissions[role]
	permission.action == input.action
}
