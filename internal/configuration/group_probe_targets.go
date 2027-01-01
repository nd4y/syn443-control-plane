package configuration

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// privateProbeTargets reviews the effective plan without resolving names.
// HomeProof has its own indicator. Cellular detection requires public IPs.
func privateProbeTargets(plan NetworkPlan) bool {
	for _, check := range plan.Activation.Checks {
		switch check.Type {
		case "https_204":
			if privateProbeURL(check.Target) {
				return true
			}
		case "tcp_banner":
			if privateProbeHost(check.Target) {
				return true
			}
		}
	}
	for _, route := range plan.Network.RouteChecks {
		// Profile leaves can run even when they are not mandatory gates.
		for _, check := range route.AllChecks() {
			switch check.Method {
			case "tcp", "ssh_banner":
				host, _, err := net.SplitHostPort(check.Target)
				if err == nil && privateProbeHost(host) {
					return true
				}
			case "tls", "https_204", "https_exit_ip", "https_exit_country", "https_status", "https_body":
				if privateProbeURL(check.Target) {
					return true
				}
			}
		}
	}
	for _, group := range plan.Graph.Balancers {
		if group.Type == "urltest" && privateProbeURL(group.URL) {
			return true
		}
	}
	return false
}

func privateProbeURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.User == nil && privateProbeHost(u.Hostname())
}

func privateProbeHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		// routecheck accepts Android's zero-padded decimal IPv4 octets.
		// Require exactly four octets, with no suffix or implicit DNS lookup.
		parts := strings.Split(host, ".")
		if len(parts) != 4 {
			return false
		}
		var octets [4]byte
		for i, part := range parts {
			n, err := strconv.ParseUint(part, 10, 8)
			if err != nil {
				return false
			}
			octets[i] = byte(n)
		}
		addr = netip.AddrFrom4(octets)
	}
	addr = addr.Unmap().WithZone("")
	return isLocalPrefix(netip.PrefixFrom(addr, addr.BitLen()))
}
