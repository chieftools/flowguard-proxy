package middleware

import (
	"io"
	"log"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.chief.tools/flowguard-proxy/cache"
	"go.chief.tools/flowguard-proxy/config"
	"go.chief.tools/flowguard-proxy/iplist"
)

// BenchmarkMatchesIPListValue measures one iplist condition with a confidence
// against a list of 100,000 addresses, for client IPs mostly outside it.
func BenchmarkMatchesIPListValue(b *testing.B) {
	rm, match, clientIPs := newIPListBenchmark(b)

	b.ReportAllocs()
	i := 0
	for b.Loop() {
		rm.matchesIPListValue(clientIPs[i&(len(clientIPs)-1)], match)
		i++
	}
}

// BenchmarkMatchesIPListValueParallel is BenchmarkMatchesIPListValue with
// concurrent requests, as on a busy server.
func BenchmarkMatchesIPListValueParallel(b *testing.B) {
	rm, match, clientIPs := newIPListBenchmark(b)

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := rand.IntN(len(clientIPs))
		for pb.Next() {
			rm.matchesIPListValue(clientIPs[i&(len(clientIPs)-1)], match)
			i++
		}
	})
}

func newIPListBenchmark(b *testing.B) (*RulesMiddleware, *config.MatchCondition, []string) {
	b.Helper()
	log.SetOutput(io.Discard)
	b.Cleanup(func() { log.SetOutput(os.Stderr) })

	random := rand.New(rand.NewPCG(1, 2))
	randomAddr := func() netip.Addr {
		return netip.AddrFrom4([4]byte{byte(1 + random.IntN(222)), byte(random.IntN(256)), byte(random.IntN(256)), byte(random.IntN(256))})
	}

	dir := b.TempDir()
	var list strings.Builder
	for range 100_000 {
		list.WriteString(randomAddr().String())
		list.WriteByte('\n')
	}
	listPath := filepath.Join(dir, "abuse.txt")
	if err := os.WriteFile(listPath, []byte(list.String()), 0o644); err != nil {
		b.Fatalf("write list: %v", err)
	}
	cacheInstance, err := cache.NewCache(filepath.Join(dir, "cache"), "FlowGuard/test", false)
	if err != nil {
		b.Fatalf("new cache: %v", err)
	}
	lists, err := iplist.New(map[string]iplist.ListConfig{
		"abuse":    {Path: listPath},
		"abuse@75": {Path: listPath},
	}, cacheInstance, false)
	if err != nil {
		b.Fatalf("new ip list manager: %v", err)
	}
	b.Cleanup(lists.Stop)

	rm := &RulesMiddleware{}
	rm.SetIPListManager(lists)

	// Load the condition from a configuration file, which prepares it for
	// matching like in production.
	configPath := filepath.Join(dir, "config.json")
	body := `{"rules": {"abuse": {"action": "block", "conditions": {"matches": [
		{"type": "iplist", "match": "in", "value": "abuse", "confidence": 75}
	]}}}}`
	if err := os.WriteFile(configPath, []byte(body), 0o644); err != nil {
		b.Fatalf("write config: %v", err)
	}
	configMgr, err := config.NewManager(configPath, "FlowGuard/test", "test", "", false)
	if err != nil {
		b.Fatalf("new config manager: %v", err)
	}
	b.Cleanup(configMgr.Stop)
	match := &configMgr.GetConfig().Rules["abuse"].Conditions.Matches[0]

	clientIPs := make([]string, 1<<16)
	for i := range clientIPs {
		clientIPs[i] = randomAddr().String()
	}

	return rm, match, clientIPs
}
