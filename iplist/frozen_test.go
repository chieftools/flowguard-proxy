package iplist

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.chief.tools/flowguard-proxy/cache"
)

// randomPrefixes returns n random IPv4 addresses and IPv6 /64s, with one in
// eight a CIDR, like the IP lists rules use.
func randomPrefixes(random *rand.Rand, n int) []netip.Prefix {
	prefixes := make([]netip.Prefix, n)
	for i := range prefixes {
		addr := randomAddr(random)
		bits := addr.BitLen()
		if addr.Is6() {
			bits = 64
		}
		if random.IntN(8) == 0 {
			bits -= 8
		}
		prefixes[i] = netip.PrefixFrom(addr, bits).Masked()
	}

	return prefixes
}

// randomAddr returns a random public IPv4 address, or one time in ten an
// IPv6 address in 2000::/3.
func randomAddr(random *rand.Rand) netip.Addr {
	if random.IntN(10) == 0 {
		var b [16]byte
		for i := range b {
			b[i] = byte(random.IntN(256))
		}
		b[0] = 0x20 | b[0]&0x1f
		return netip.AddrFrom16(b)
	}

	return netip.AddrFrom4([4]byte{byte(1 + random.IntN(222)), byte(random.IntN(256)), byte(random.IntN(256)), byte(random.IntN(256))})
}

func TestFrozenSetMatchesSet(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))

	for _, size := range []int{0, 10, 2000, 20000} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			prefixes := randomPrefixes(random, size)
			set := NewSet(prefixes)
			frozen := set.Freeze()

			probes := []netip.Addr{{}, netip.MustParseAddr("fe80::1%eth0")}
			for _, prefix := range prefixes {
				probes = append(probes, prefix.Addr())
				if prefix.Addr().Is4() {
					probes = append(probes, netip.AddrFrom16(prefix.Addr().As16()))
				}
			}
			for range 20000 {
				probes = append(probes, randomAddr(random))
			}

			for _, addr := range probes {
				if got, want := frozen.Contains(addr), set.Contains(addr); got != want {
					t.Fatalf("frozen Contains(%s) = %v, set Contains = %v", addr, got, want)
				}
			}
		})
	}

	var nilFrozen *FrozenSet
	if nilFrozen.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("nil frozen set contains an address")
	}
}

func TestLargeListsAnswerFromFrozenSet(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 4))
	dir := t.TempDir()
	cacheInstance, err := cache.NewCache(filepath.Join(dir, "cache"), "test-agent", false)
	if err != nil {
		t.Fatal(err)
	}

	for _, size := range []int{freezeMinPrefixes - 1, freezeMinPrefixes} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			prefixes := make(map[netip.Prefix]struct{}, size)
			for len(prefixes) < size {
				addr := randomAddr(random)
				prefixes[netip.PrefixFrom(addr, addr.BitLen())] = struct{}{}
			}
			var lines strings.Builder
			for prefix := range prefixes {
				lines.WriteString(prefix.Addr().String() + "\n")
			}
			path := filepath.Join(dir, fmt.Sprintf("list-%d.txt", size))
			if err := os.WriteFile(path, []byte(lines.String()), 0o644); err != nil {
				t.Fatal(err)
			}

			list := &IPList{name: "test", config: ListConfig{Path: path}}
			if err := list.load(cacheInstance, false); err != nil {
				t.Fatal(err)
			}

			lookup := list.lookup.Load()
			if frozen := lookup.frozen != nil; frozen != (size >= freezeMinPrefixes) {
				t.Fatalf("list of %d prefixes frozen = %v", size, frozen)
			}
			if list.entries != size {
				t.Fatalf("entries = %d, want %d", list.entries, size)
			}
			for prefix := range prefixes {
				if !lookup.Contains(prefix.Addr()) {
					t.Fatalf("list does not contain %s", prefix.Addr())
				}
			}
			if lookup.Contains(netip.MustParseAddr("0.0.0.1")) {
				t.Fatal("list contains an address it does not list")
			}
		})
	}
}
