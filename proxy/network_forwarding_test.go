package proxy

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// dockerNatListing is iptables -t nat -S on a host where Docker publishes
// ports 80 and 443 of a container, with FlowGuard's own redirect installed.
const dockerNatListing = `-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N DOCKER
-A PREROUTING -i eth0 -d 203.0.113.10/32 -p tcp -m tcp --dport 443 -m comment --comment "FlowGuard" -j DNAT --to-destination 203.0.113.10:20443
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 172.18.0.0/16 ! -o br-0123456789ab -j MASQUERADE
-A DOCKER -i br-0123456789ab -j RETURN
-A DOCKER ! -i br-0123456789ab -p tcp -m tcp --dport 80 -j DNAT --to-destination 172.18.0.2:80
-A DOCKER ! -i br-0123456789ab -p tcp -m tcp --dport 443 -j DNAT --to-destination 172.18.0.2:443
-A DOCKER ! -i br-0123456789ab -p tcp -m tcp --dport 81 -j DNAT --to-destination 172.18.0.2:81
`

func noLocalAddresses(netip.Addr) bool { return false }

func TestForwardedBackendPorts(t *testing.T) {
	bindIPv4 := []netip.Addr{netip.MustParseAddr("203.0.113.10")}
	bindIPv6 := []netip.Addr{netip.MustParseAddr("2001:db8::10")}

	tests := []struct {
		name    string
		listing string
		bind    []netip.Addr
		isLocal func(netip.Addr) bool
		want    []forwardedBackendPort
	}{
		{
			name:    "docker published ports",
			listing: dockerNatListing,
			bind:    bindIPv4,
			isLocal: noLocalAddresses,
			want: []forwardedBackendPort{
				{Port: 80, Chain: "DOCKER", Destination: "172.18.0.2:80"},
				{Port: 443, Chain: "DOCKER", Destination: "172.18.0.2:443"},
			},
		},
		{
			name:    "no nat rules",
			listing: "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n",
			bind:    bindIPv4,
			isLocal: noLocalAddresses,
		},
		{
			name: "rule only in PREROUTING",
			listing: `-N DOCKER
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 443 -j DNAT --to-destination 172.17.0.2:443
`,
			bind:    bindIPv4,
			isLocal: noLocalAddresses,
		},
		{
			name: "port published on another host address",
			listing: `-N DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER -d 10.0.0.5/32 ! -i docker0 -p tcp -m tcp --dport 443 -j DNAT --to-destination 172.17.0.2:443
`,
			bind:    bindIPv4,
			isLocal: noLocalAddresses,
		},
		{
			name: "port published on the bind address",
			listing: `-N DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER -d 203.0.113.10/32 ! -i docker0 -p tcp -m tcp --dport 443 -j DNAT --to-destination 172.17.0.2:443
`,
			bind:    bindIPv4,
			isLocal: noLocalAddresses,
			want:    []forwardedBackendPort{{Port: 443, Chain: "DOCKER", Destination: "172.17.0.2:443"}},
		},
		{
			name: "udp only",
			listing: `-N DOCKER
-A OUTPUT -j DOCKER
-A DOCKER -p udp -m udp --dport 443 -j DNAT --to-destination 172.17.0.2:443
`,
			bind:    bindIPv4,
			isLocal: noLocalAddresses,
		},
		{
			name: "multiport range and goto",
			listing: `-N FORWARDS
-A OUTPUT -g FORWARDS
-A FORWARDS -p tcp -m multiport --dports 22,400:500 -j DNAT --to-destination 10.88.0.4
`,
			bind:    bindIPv4,
			isLocal: noLocalAddresses,
			want:    []forwardedBackendPort{{Port: 443, Chain: "FORWARDS", Destination: "10.88.0.4"}},
		},
		{
			name: "forwarded to a local address",
			listing: `-A OUTPUT -d 203.0.113.10/32 -p tcp -m tcp --dport 80 -j DNAT --to-destination 127.0.0.1:8080
-A OUTPUT -d 203.0.113.10/32 -p tcp -m tcp --dport 443 -j DNAT --to-destination 203.0.113.10:8443
`,
			bind: bindIPv4,
			isLocal: func(addr netip.Addr) bool {
				return addr.IsLoopback() || addr == netip.MustParseAddr("203.0.113.10")
			},
		},
		{
			name: "ipv6 docker",
			listing: `-N DOCKER
-A OUTPUT ! -d ::1/128 -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER ! -i br-0123456789ab -p tcp -m tcp --dport 443 -j DNAT --to-destination [fd00:dead:beef::2]:443
`,
			bind:    bindIPv6,
			isLocal: noLocalAddresses,
			want:    []forwardedBackendPort{{Port: 443, Chain: "DOCKER", Destination: "[fd00:dead:beef::2]:443"}},
		},
		{
			name: "jump loop",
			listing: `-N A
-N B
-A OUTPUT -j A
-A A -j B
-A B -j A
`,
			bind:    bindIPv4,
			isLocal: noLocalAddresses,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := forwardedBackendPorts(tt.listing, tt.bind, tt.isLocal)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("forwardedBackendPorts() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestInspectBackendForwarding(t *testing.T) {
	const listCommand = "iptables -t nat -S"
	bindAddrs := []string{"203.0.113.10", "2001:db8::10"}

	t.Run("docker published ports block transparent mode", func(t *testing.T) {
		runner := &inspectionCommandRunner{responses: map[string]inspectionCommandResult{
			listCommand: {output: dockerNatListing},
		}}
		got := inspectBackendForwardingWithRunner(4, "iptables", bindAddrs, runner, noLocalAddresses)
		if got.Ready {
			t.Fatalf("Ready = true, want false: %s", got.Details)
		}
		if got.Name != "IPv4 backend on this machine" {
			t.Errorf("Name = %q", got.Name)
		}
		for _, want := range []string{"port 80 to 172.18.0.2:80", "port 443 to 172.18.0.2:443", "nat chain DOCKER", "headers mode"} {
			if !strings.Contains(got.Details, want) {
				t.Errorf("Details %q does not contain %q", got.Details, want)
			}
		}
	})

	t.Run("no forwarding", func(t *testing.T) {
		runner := &inspectionCommandRunner{responses: map[string]inspectionCommandResult{
			listCommand: {output: "-P OUTPUT ACCEPT\n"},
		}}
		got := inspectBackendForwardingWithRunner(4, "iptables", bindAddrs, runner, noLocalAddresses)
		if !got.Ready {
			t.Fatalf("Ready = false, want true: %s", got.Details)
		}
	})

	t.Run("listing failure does not block", func(t *testing.T) {
		runner := &inspectionCommandRunner{responses: map[string]inspectionCommandResult{
			listCommand: {output: "iptables: can't initialize iptables table `nat'", err: errors.New("exit status 3")},
		}}
		got := inspectBackendForwardingWithRunner(4, "iptables", bindAddrs, runner, noLocalAddresses)
		if !got.Ready {
			t.Fatalf("Ready = false, want true: %s", got.Details)
		}
		if !strings.Contains(got.Details, "can't initialize") {
			t.Errorf("Details = %q, want the command output", got.Details)
		}
	})
}

func TestSplitIptablesRule(t *testing.T) {
	got := splitIptablesRule(`-A INPUT -d 203.0.113.10/32 -m comment --comment "FlowGuard direct-port guard" -j DROP`)
	want := []string{"-A", "INPUT", "-d", "203.0.113.10/32", "-m", "comment", "--comment", "FlowGuard direct-port guard", "-j", "DROP"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("splitIptablesRule() = %#v, want %#v", got, want)
	}
}
