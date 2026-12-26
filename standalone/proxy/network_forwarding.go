package proxy

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// transparentBackendPorts are the ports FlowGuard connects to on its bind
// address for plain HTTP and HTTPS backends.
var transparentBackendPorts = []int{80, 443}

// forwardedBackendPort is a backend port that a nat rule forwards to an
// address that is not on this machine.
type forwardedBackendPort struct {
	Port        int
	Chain       string
	Destination string
}

// inspectBackendForwarding reports whether FlowGuard's connections to its
// backend ports are forwarded away from this machine by a nat rule, such as
// the DNAT rules Docker and Podman install for published container ports.
//
// Transparent mode recognizes a backend's replies in mangle OUTPUT, which
// only sees packets sent by processes on this machine. A reply from a
// container arrives through its bridge instead, is routed towards the
// client and never reaches FlowGuard. Its startup probe cannot notice this,
// because the probe connects to a listener of its own.
func inspectBackendForwarding(family int, command string, bindAddrs []string) NetworkPrerequisite {
	return inspectBackendForwardingWithRunner(family, command, bindAddrs, execNetworkCommandRunner{}, isLocalMachineAddress)
}

func inspectBackendForwardingWithRunner(
	family int,
	command string,
	bindAddrs []string,
	runner networkCommandRunner,
	isLocal func(netip.Addr) bool,
) NetworkPrerequisite {
	name := fmt.Sprintf("IPv%d backend on this machine", family)
	output, err := runner.Output(command, "-t", "nat", "-S")
	if err != nil {
		// Without the nat table there is nothing to forward the backend
		// ports, and a listing failure must not block a working setup.
		return NetworkPrerequisite{
			Name: name, Ready: true,
			Details: "could not list the nat table to check for forwarded backend ports: " + commandFailureDetails(output, err),
		}
	}

	var addrs []netip.Addr
	for _, raw := range bindAddrs {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if (family == 4) == addr.Is4() {
			addrs = append(addrs, addr)
		}
	}

	forwarded := forwardedBackendPorts(string(output), addrs, isLocal)
	if len(forwarded) == 0 {
		return NetworkPrerequisite{
			Name: name, Ready: true,
			Details: "no nat rule forwards ports 80 or 443 of the bind addresses elsewhere",
		}
	}

	descriptions := make([]string, 0, len(forwarded))
	for _, port := range forwarded {
		descriptions = append(descriptions, fmt.Sprintf("port %d to %s (nat chain %s)", port.Port, port.Destination, port.Chain))
	}
	return NetworkPrerequisite{
		Name:  name,
		Ready: false,
		Details: fmt.Sprintf(
			"%s forwards %s, so the backend runs in a container or elsewhere and its replies bypass FlowGuard; "+
				"use headers mode, or run the backend on this machine (for a container: host networking)",
			command, strings.Join(descriptions, ", "),
		),
	}
}

// forwardedBackendPorts returns the backend ports that a DNAT rule reachable
// from the nat OUTPUT chain forwards to an address outside this machine.
// The listing is the output of iptables -t nat -S.
func forwardedBackendPorts(listing string, bindAddrs []netip.Addr, isLocal func(netip.Addr) bool) []forwardedBackendPort {
	rules := make(map[string][][]string)
	for _, line := range strings.Split(listing, "\n") {
		fields := splitIptablesRule(strings.TrimSpace(line))
		if len(fields) < 2 || fields[0] != "-A" {
			continue
		}
		rules[fields[1]] = append(rules[fields[1]], fields[2:])
	}

	// Follow jumps from OUTPUT, since FlowGuard's own connections only pass
	// that chain. Docker reaches its DOCKER chain from OUTPUT for local
	// destinations, while FlowGuard's redirect lives in PREROUTING.
	visited := map[string]bool{"OUTPUT": true}
	queue := []string{"OUTPUT"}
	var forwarded []forwardedBackendPort
	seen := make(map[int]bool)
	for len(queue) > 0 {
		chain := queue[0]
		queue = queue[1:]
		for _, args := range rules[chain] {
			target := iptablesOption(args, "-j")
			if target.value == "" {
				target = iptablesOption(args, "-g")
			}
			if _, isChain := rules[target.value]; isChain && !visited[target.value] {
				visited[target.value] = true
				queue = append(queue, target.value)
				continue
			}
			if target.value != "DNAT" || strings.Contains(iptablesOption(args, "--comment").value, "FlowGuard") {
				continue
			}
			destination := iptablesOption(args, "--to-destination").value
			if destination == "" || dnatTargetIsLocal(destination, isLocal) {
				continue
			}
			if !iptablesRuleMatchesTCP(args) || !iptablesRuleMatchesBindAddress(args, bindAddrs) {
				continue
			}
			for _, port := range transparentBackendPorts {
				if !seen[port] && iptablesRuleMatchesPort(args, port) {
					seen[port] = true
					forwarded = append(forwarded, forwardedBackendPort{Port: port, Chain: chain, Destination: destination})
				}
			}
		}
	}
	slices.SortFunc(forwarded, func(a, b forwardedBackendPort) int { return a.Port - b.Port })
	return forwarded
}

type iptablesOptionValue struct {
	value   string
	negated bool
}

// iptablesOption returns the value of the first occurrence of an option in
// a rule, and whether a "!" precedes the option.
func iptablesOption(args []string, name string) iptablesOptionValue {
	for i, arg := range args {
		if arg == name && i+1 < len(args) {
			return iptablesOptionValue{value: args[i+1], negated: i > 0 && args[i-1] == "!"}
		}
	}
	return iptablesOptionValue{}
}

func iptablesRuleMatchesTCP(args []string) bool {
	protocol := iptablesOption(args, "-p")
	if protocol.value == "" {
		return true
	}
	isTCP := protocol.value == "tcp" || protocol.value == "6"
	return isTCP != protocol.negated
}

func iptablesRuleMatchesBindAddress(args []string, bindAddrs []netip.Addr) bool {
	destination := iptablesOption(args, "-d")
	if destination.value == "" {
		return true
	}
	for _, addr := range bindAddrs {
		matched := false
		for _, raw := range strings.Split(destination.value, ",") {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				if single, err := netip.ParseAddr(raw); err == nil {
					prefix = netip.PrefixFrom(single, single.BitLen())
				} else {
					continue
				}
			}
			if prefix.Contains(addr) {
				matched = true
				break
			}
		}
		if matched != destination.negated {
			return true
		}
	}
	return false
}

func iptablesRuleMatchesPort(args []string, port int) bool {
	ports := iptablesOption(args, "--dport")
	if ports.value == "" {
		ports = iptablesOption(args, "--dports")
	}
	if ports.value == "" {
		return true
	}
	return iptablesPortListContains(ports.value, port) != ports.negated
}

// iptablesPortListContains reports whether a port list such as "80",
// "80:90" or "80,443,8000:8100" contains a port.
func iptablesPortListContains(list string, port int) bool {
	for _, item := range strings.Split(list, ",") {
		low, high, isRange := strings.Cut(item, ":")
		first, err := strconv.Atoi(low)
		if err != nil {
			continue
		}
		last := first
		if isRange {
			if last, err = strconv.Atoi(high); err != nil {
				continue
			}
		}
		if port >= first && port <= last {
			return true
		}
	}
	return false
}

// dnatTargetIsLocal reports whether a --to-destination value such as
// "172.17.0.2:80" or "[2001:db8::2]:443" names an address on this machine,
// whose replies still pass mangle OUTPUT.
func dnatTargetIsLocal(destination string, isLocal func(netip.Addr) bool) bool {
	host := destination
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end > 0 {
			host = host[1:end]
		}
	} else if strings.Count(host, ":") == 1 {
		host, _, _ = strings.Cut(host, ":")
	}
	// A range such as 10.0.0.2-10.0.0.5 is local only if its start is.
	host, _, _ = strings.Cut(host, "-")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return isLocal(addr.Unmap())
}

func isLocalMachineAddress(addr netip.Addr) bool {
	if addr.IsLoopback() {
		return true
	}
	addresses, err := interfaceAddresses()
	if err != nil {
		return false
	}
	for _, candidate := range addresses {
		if parsed, err := netip.ParseAddr(candidate.Address); err == nil && parsed.Unmap() == addr {
			return true
		}
	}
	return false
}

// splitIptablesRule splits a rule as iptables -S prints it into fields,
// keeping a double-quoted comment as one field.
func splitIptablesRule(line string) []string {
	var fields []string
	var current strings.Builder
	inQuotes, hasField := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && inQuotes && i+1 < len(line):
			i++
			current.WriteByte(line[i])
		case c == '"':
			inQuotes = !inQuotes
			hasField = true
		case (c == ' ' || c == '\t') && !inQuotes:
			if hasField {
				fields = append(fields, current.String())
				current.Reset()
				hasField = false
			}
		default:
			current.WriteByte(c)
			hasField = true
		}
	}
	if hasField {
		fields = append(fields, current.String())
	}
	return fields
}
