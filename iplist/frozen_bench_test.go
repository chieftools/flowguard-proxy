package iplist

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"testing"
)

var benchmarkSink bool

// BenchmarkSetContains compares Set and FrozenSet lookups of mostly absent
// addresses in random order, and reports the heap each takes.
func BenchmarkSetContains(b *testing.B) {
	for _, size := range []int{500, 2000, 10000, 100000} {
		random := rand.New(rand.NewPCG(1, 2))
		prefixes := randomPrefixes(random, size)
		probes := make([]netip.Addr, 1<<16)
		for i := range probes {
			if random.IntN(50) == 0 {
				probes[i] = prefixes[random.IntN(size)].Addr()
				continue
			}
			probes[i] = randomAddr(random)
		}

		var set *Set
		setHeap := heapGrowth(func() { set = NewSet(prefixes) })
		var frozen *FrozenSet
		frozenHeap := heapGrowth(func() { frozen = set.Freeze() })

		for _, impl := range []struct {
			name     string
			heap     uint64
			contains func(netip.Addr) bool
		}{
			{"set", setHeap, set.Contains},
			{"frozen", frozenHeap, frozen.Contains},
		} {
			b.Run(fmt.Sprintf("size=%d/%s", size, impl.name), func(b *testing.B) {
				i := 0
				for b.Loop() {
					benchmarkSink = impl.contains(probes[i&(len(probes)-1)])
					i++
				}
				b.ReportMetric(float64(impl.heap), "heap-B")
			})
		}
	}
}

// heapGrowth returns how much the live heap grows by what build keeps.
func heapGrowth(build func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	build()
	runtime.GC()
	runtime.ReadMemStats(&after)
	if after.HeapAlloc < before.HeapAlloc {
		return 0
	}

	return after.HeapAlloc - before.HeapAlloc
}
