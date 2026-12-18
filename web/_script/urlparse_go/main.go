// Reads JSON {"kind": "url"|"ip"|"email", "value": "..."} lines on stdin, writes Go's parse result per line.
package main

import (
	"bufio"
	"encoding/json"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
)

func main() {
	in := bufio.NewScanner(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var req struct{ Kind, Value string }
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			panic(err)
		}
		res := map[string]any{}
		switch req.Kind {
		case "url":
			u, err := url.Parse(req.Value)
			if err != nil {
				res["error"] = err.Error()
			} else {
				res = map[string]any{"scheme": u.Scheme, "user": u.User.String(), "host": u.Hostname(), "port": u.Port(), "path": u.Path}
			}
		case "ip":
			if ip := net.ParseIP(req.Value); ip != nil {
				res["net.ParseIP"] = ip.String()
			} else {
				res["net.ParseIP"] = nil
			}
			if a, err := netip.ParseAddr(req.Value); err == nil {
				res["netip.ParseAddr"] = a.String()
			} else {
				res["netip.ParseAddr"] = nil
			}
		case "email":
			a, err := mail.ParseAddress(req.Value)
			if err != nil {
				res["error"] = err.Error()
			} else {
				res["address"] = a.Address
				res["name"] = a.Name
			}
		}
		if err := out.Encode(res); err != nil {
			panic(err)
		}
	}
}
