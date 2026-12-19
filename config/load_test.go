package config

import (
	"net/netip"
	"testing"
)

func TestComputeSortedRules(t *testing.T) {
	manager := &Manager{}

	sorted := manager.computeSortedRules(map[string]*Rule{
		"z-last":     {ID: "z-last"},
		"zero-first": {ID: "zero-first", SortOrder: sortOrderPtr(0)},
		"a-next":     {ID: "a-next", SortOrder: sortOrderPtr(1)},
		"b-next":     {ID: "b-next", SortOrder: sortOrderPtr(1)},
		"c-mid":      {ID: "c-mid", SortOrder: sortOrderPtr(2)},
	})

	if len(sorted) != 5 {
		t.Fatalf("expected 5 sorted rules, got %d", len(sorted))
	}

	got := []string{sorted[0].ID, sorted[1].ID, sorted[2].ID, sorted[3].ID, sorted[4].ID}
	want := []string{"zero-first", "a-next", "b-next", "c-mid", "z-last"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expected order %v, got %v", want, got)
		}
	}

	if manager.computeSortedRules(nil) != nil {
		t.Fatal("expected nil rules to return nil")
	}
}

func TestLoadHydratesIDsAndSortsRules(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "id": "cfg-123",
	"rules": {
    "zero-rule": {
      "action": "action-zero",
      "sort_order": 0,
      "conditions": {
        "matches": [
          {
            "type": "path",
            "match": "starts-with",
            "value": "/zero"
          }
        ]
      }
    },
    "z-rule": {
      "action": "action-z",
      "conditions": {
        "matches": [
          {
            "type": "path",
            "match": "starts-with",
            "value": "/z"
          }
        ]
      }
    },
    "a-rule": {
      "action": "action-a",
      "sort_order": 1,
      "conditions": {
        "matches": [
          {
            "type": "path",
            "match": "starts-with",
            "value": "/a"
          }
        ]
      }
    }
  },
  "actions": {
    "action-zero": {
      "action": "block",
      "status": 401
    },
    "action-z": {
      "action": "block",
      "status": 403
    },
    "action-a": {
      "action": "block",
      "status": 429
    }
  }
}`)

	manager, err := loadTestManager(configPath)
	if err != nil {
		t.Fatalf("load manager: %v", err)
	}

	if manager.currentConfigID != "cfg-123" {
		t.Fatalf("expected current config id cfg-123, got %s", manager.currentConfigID)
	}

	if manager.config.Rules["a-rule"].ID != "a-rule" || manager.config.Rules["z-rule"].ID != "z-rule" {
		t.Fatal("expected rule IDs to be hydrated from map keys")
	}

	if manager.config.Actions["action-a"].ID != "action-a" || manager.config.Actions["action-z"].ID != "action-z" {
		t.Fatal("expected action IDs to be hydrated from map keys")
	}

	if len(manager.sortedRules) != 3 {
		t.Fatalf("expected 3 sorted rules, got %d", len(manager.sortedRules))
	}
	if manager.sortedRules[0].ID != "zero-rule" || manager.sortedRules[1].ID != "a-rule" || manager.sortedRules[2].ID != "z-rule" {
		t.Fatalf("unexpected sorted rule order: %s, %s, %s", manager.sortedRules[0].ID, manager.sortedRules[1].ID, manager.sortedRules[2].ID)
	}
}

func TestLoadIgnoresUnknownConfigFields(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "$schema": "https://schemas.example.test/flowguard-preview.json",
  "id": "cfg-forward-compatible",
  "future_policy": {
    "mode": "observe"
  },
  "server": {
    "advertise_http3": false,
    "future_listener": {
      "enabled": true
    }
  }
}`)

	manager, err := loadTestManager(configPath)
	if err != nil {
		t.Fatalf("load manager: %v", err)
	}

	if manager.config.ID != "cfg-forward-compatible" {
		t.Fatalf("expected known config id to load, got %q", manager.config.ID)
	}
	if manager.config.Server == nil || manager.config.Server.AdvertiseHTTP3 == nil {
		t.Fatal("expected known nested server setting to load")
	}
	if *manager.config.Server.AdvertiseHTTP3 {
		t.Fatal("expected advertise_http3 to remain false")
	}
}

func sortOrderPtr(v int) *int {
	return &v
}

func TestLoadRejectsAllProtocolsDisabled(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "server": {
    "protocols": {
      "http1": false,
      "http2": false,
      "http3": false
    }
  }
}`)

	_, err := loadTestManager(configPath)
	if err == nil {
		t.Fatal("expected all protocols disabled to be rejected")
	}
	if err.Error() != "server.protocols must enable at least one protocol" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadAcceptsChallengeAction(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "challenges": {
    "cookie_name": "fg_clearance",
    "min_page_time_ms": 1500,
    "bind_ip": false,
    "bind_user_agent": false,
    "pow": {
      "difficulty_bits": 1,
      "challenge_ttl_seconds": 120,
      "algorithm": "pbkdf2-sha256",
      "pbkdf2_iterations": 1
    }
  },
  "rules": {
    "challenge-admin": {
      "action": "pow-action",
      "conditions": {
        "matches": [
          {
            "type": "path",
            "match": "starts-with",
            "value": "/admin"
          }
        ]
      }
    }
  },
  "actions": {
    "pow-action": {
      "action": "challenge",
      "challenge": {
        "type": "pow",
        "clearance_scope": "rule",
        "ttl_seconds": 60,
        "min_page_time_ms": 1500,
        "difficulty_bits": 1,
        "pbkdf2_iterations": 1
      }
    }
  }
}`)

	manager, err := loadTestManager(configPath)
	if err != nil {
		t.Fatalf("load manager: %v", err)
	}

	action := manager.config.Actions["pow-action"]
	if action == nil || action.Challenge == nil {
		t.Fatal("expected challenge action to load")
	}
	if action.Challenge.ClearanceScope != "rule" {
		t.Fatalf("expected rule clearance scope, got %q", action.Challenge.ClearanceScope)
	}
}

func TestLoadRejectsInvalidChallengeMinPageTime(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "challenges": {
    "min_page_time_ms": 60001
  }
}`)

	_, err := loadTestManager(configPath)
	if err == nil {
		t.Fatal("expected invalid challenge minimum page time to be rejected")
	}
	if err.Error() != "challenges.min_page_time_ms must be between 0 and 60000" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsInvalidChallengeScope(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "actions": {
    "pow-action": {
      "action": "challenge",
      "challenge": {
        "clearance_scope": "session"
      }
    }
  }
}`)

	_, err := loadTestManager(configPath)
	if err == nil {
		t.Fatal("expected invalid challenge scope to be rejected")
	}
	if err.Error() != `invalid challenge.clearance_scope "session" in action "pow-action"` {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsInvalidNestedPoWDifficulty(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "challenges": {
    "pow": {
      "difficulty_bits": 31
    }
  }
}`)

	_, err := loadTestManager(configPath)
	if err == nil {
		t.Fatal("expected invalid nested PoW difficulty to be rejected")
	}
	if err.Error() != "challenges.pow.difficulty_bits must be between 1 and 30" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsInvalidNestedPoWAlgorithm(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "challenges": {
    "pow": {
      "algorithm": "md5"
    }
  }
}`)

	_, err := loadTestManager(configPath)
	if err == nil {
		t.Fatal("expected invalid nested PoW algorithm to be rejected")
	}
	if err.Error() != `challenges.pow.algorithm must be "pbkdf2-sha256" or "sha256"` {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsInvalidNestedPoWEffortMode(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "challenges": {
    "pow": {
      "effort_mode": "instant"
    }
  }
}`)

	_, err := loadTestManager(configPath)
	if err == nil {
		t.Fatal("expected invalid nested PoW effort mode to be rejected")
	}
	if err.Error() != `challenges.pow.effort_mode must be "calibrated" or "probabilistic"` {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsInvalidNestedPoWWorkUnits(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "challenges": {
    "pow": {
      "work_units": 100001
    }
  }
}`)

	_, err := loadTestManager(configPath)
	if err == nil {
		t.Fatal("expected invalid nested PoW work units to be rejected")
	}
	if err.Error() != "challenges.pow.work_units must be between 1 and 100000" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsZeroChallengeTokenTTL(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "challenges": {
    "pow": {
      "challenge_ttl_seconds": 0
    }
  }
}`)

	_, err := loadTestManager(configPath)
	if err == nil {
		t.Fatal("expected zero challenge token TTL to be rejected")
	}
	if err.Error() != "challenges.pow.challenge_ttl_seconds must be greater than 0" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadBuildsIPMatchTargets(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "rules": {
    "ip-rule": {
      "action": "block",
      "conditions": {
        "matches": [
          {"type": "ip", "match": "in", "values": ["203.0.113.0/24", "2001:db8::1"]},
          {"type": "path", "match": "in", "values": ["/a"]}
        ],
        "groups": [
          {"matches": [{"type": "proxy-ip", "match": "equals", "value": "198.51.100.7"}]}
        ]
      }
    }
  }
}`)

	manager, err := loadTestManager(configPath)
	if err != nil {
		t.Fatalf("load manager: %v", err)
	}

	conditions := manager.config.Rules["ip-rule"].Conditions
	ipMatch := conditions.Matches[0]
	proxyIPMatch := conditions.Groups[0].Matches[0]
	if ipMatch.ipTargets == nil || proxyIPMatch.ipTargets == nil {
		t.Fatal("expected ip and proxy-ip match targets to be built at load")
	}
	if conditions.Matches[1].ipTargets != nil {
		t.Fatal("expected no IP targets for a path match")
	}

	for _, test := range []struct {
		match *MatchCondition
		addr  string
		want  bool
	}{
		{&ipMatch, "203.0.113.10", true},
		{&ipMatch, "2001:db8::1", true},
		{&ipMatch, "2001:db8::2", false},
		{&proxyIPMatch, "198.51.100.7", true},
		{&proxyIPMatch, "198.51.100.8", false},
	} {
		if got := test.match.IPTargets().Contains(netip.MustParseAddr(test.addr)); got != test.want {
			t.Fatalf("IPTargets().Contains(%s) = %v, want %v", test.addr, got, test.want)
		}
	}
}

func TestLoadBuildsInMatchValueSets(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "rules": {
    "agent-rule": {
      "action": "block",
      "conditions": {
        "matches": [
          {"type": "agent", "match": "in", "case_insensitive": true, "values": ["BadBot/1.0", "Scraper"]},
          {"type": "method", "match": "not-in", "values": ["GET", "HEAD"]},
          {"type": "path", "match": "equals", "value": "/a"}
        ]
      }
    }
  }
}`)

	manager, err := loadTestManager(configPath)
	if err != nil {
		t.Fatalf("load manager: %v", err)
	}

	matches := manager.config.Rules["agent-rule"].Conditions.Matches
	if _, ok := matches[0].valueSet["badbot/1.0"]; !ok || len(matches[0].valueSet) != 2 {
		t.Fatalf("case-insensitive value set = %v, want lowercased values", matches[0].valueSet)
	}
	if _, ok := matches[1].valueSet["GET"]; !ok || len(matches[1].valueSet) != 2 {
		t.Fatalf("case-sensitive value set = %v, want values unchanged", matches[1].valueSet)
	}
	if matches[2].valueSet != nil {
		t.Fatal("expected no value set for an equals match")
	}
}

func TestLoadBuildsIPListConfidenceNames(t *testing.T) {
	configPath := writeTestConfig(t, `{
  "rules": {
    "list-rule": {
      "action": "block",
      "conditions": {
        "matches": [
          {"type": "iplist", "match": "in", "value": "abuse", "confidence": 75},
          {"type": "proxy-iplist", "match": "not-in", "value": "proxies", "confidence": 90},
          {"type": "iplist", "match": "in", "value": "plain"}
        ]
      }
    }
  }
}`)

	manager, err := loadTestManager(configPath)
	if err != nil {
		t.Fatalf("load manager: %v", err)
	}

	matches := manager.config.Rules["list-rule"].Conditions.Matches
	for i, want := range []string{"abuse@75", "proxies@90", ""} {
		if matches[i].confidenceList != want {
			t.Fatalf("match %d confidence list = %q, want %q", i, matches[i].confidenceList, want)
		}
		if got := matches[i].ConfidenceListName(); got != want {
			t.Fatalf("match %d ConfidenceListName() = %q, want %q", i, got, want)
		}
	}

	unloaded := MatchCondition{Type: "iplist", Value: "abuse", Confidence: 50}
	if got := unloaded.ConfidenceListName(); got != "abuse@50" {
		t.Fatalf("unloaded ConfidenceListName() = %q, want abuse@50", got)
	}
}
