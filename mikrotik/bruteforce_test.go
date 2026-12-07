package mikrotik

import (
	"strings"
	"testing"
	"time"
)

func bruteSettings() BruteForceSettings {
	return BruteForceSettings{Enabled: true, WAN: "ether1", Ports: "22,8291", Trusted: "203.0.113.10/32,192.168.88.0/24", Ban: "1d", Acknowledged: true}
}

func TestBruteForceGenerationAndOrder(t *testing.T) {
	device := &Info{RouterOS: "7.15", Packages: []Package{{Name: "routeros"}}}
	result := Generate(device, []Iface{{Name: "ether1"}}, &Settings{BruteForce: bruteSettings()}, time.Time{})
	if !result.OK {
		t.Fatal(result.Error)
	}
	// List actions pass through; order must avoid all stages matching one packet.
	last := -1
	for _, text := range []string{"mti-brute-trusted-0", "mti-brute-trusted-1", "mti-brute-ban", "mti-brute-drop", "mti-brute-stage3", "mti-brute-stage2", "mti-brute-stage1", "mti-brute-return", "mti-brute-jump"} {
		next := strings.Index(result.Script, text)
		if next <= last {
			t.Fatalf("missing or incorrectly ordered %s", text)
		}
		last = next
	}
	for _, text := range []string{"address-list-timeout=5m", "address-list-timeout=15m", "address-list-timeout=1h", "address-list-timeout=1d", "src-address-list=mti-brute-block action=drop", "in-interface=ether1 protocol=tcp dst-port=22,8291 connection-state=new tcp-flags=syn action=jump jump-target=mti-brute disabled=yes", "move [find where comment=\"mti-brute-jump\"] destination=0", "already exist"} {
		if !strings.Contains(result.Script, text) {
			t.Errorf("missing %s", text)
		}
	}
	for _, forbidden := range []string{"chain=forward", "/ipv6 firewall", "action=accept", "/ip service"} {
		if strings.Contains(result.Script, forbidden) {
			t.Errorf("unexpected %s", forbidden)
		}
	}
}

func TestBruteForceValidation(t *testing.T) {
	device := &Info{RouterOS: "7.15", Packages: []Package{{Name: "routeros"}}}
	ifaces := []Iface{{Name: "ether1"}, {Name: "disabled", Disabled: true}}
	cases := map[string]func(*BruteForceSettings){
		"missing acknowledgement": func(s *BruteForceSettings) { s.Acknowledged = false },
		"missing wan":             func(s *BruteForceSettings) { s.WAN = "other" },
		"disabled wan":            func(s *BruteForceSettings) { s.WAN = "disabled" },
		"missing ports":           func(s *BruteForceSettings) { s.Ports = "" },
		"invalid port":            func(s *BruteForceSettings) { s.Ports = "22,65536" },
		"port injection":          func(s *BruteForceSettings) { s.Ports = "22\n:put" },
		"duplicate ports":         func(s *BruteForceSettings) { s.Ports = "22,022" },
		"too many ports":          func(s *BruteForceSettings) { s.Ports = "1,2,3,4,5,6,7,8,9" },
		"bad ban":                 func(s *BruteForceSettings) { s.Ban = "0s" },
		"missing trusted":         func(s *BruteForceSettings) { s.Trusted = "" },
		"all trusted":             func(s *BruteForceSettings) { s.Trusted = "0.0.0.0/0" },
		"ipv6":                    func(s *BruteForceSettings) { s.Trusted = "::ffff:192.0.2.1" },
		"bad cidr":                func(s *BruteForceSettings) { s.Trusted = "203.0.113.0/99" },
		"too many trusted":        func(s *BruteForceSettings) { s.Trusted = "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := bruteSettings()
			mutate(&s)
			if result := Generate(device, ifaces, &Settings{BruteForce: s}, time.Time{}); result.OK {
				t.Fatalf("expected validation failure: %+v", result)
			}
		})
	}
	for _, settings := range []Settings{
		{BruteForce: bruteSettings(), Security: SecuritySettings{Enabled: true}},
		{BruteForce: bruteSettings(), PortForward: PortForwardSettings{Enabled: true}},
		{BruteForce: bruteSettings(), WAN: WANSettings{Enabled: true}},
		{BruteForce: bruteSettings(), GeoNAT: GeoNATSettings{Enabled: true}},
	} {
		if result := Generate(device, ifaces, &settings, time.Time{}); result.OK || !strings.Contains(result.Error, "отдельный скрипт") {
			t.Fatalf("expected independent script: %+v", result)
		}
	}
}

func TestBruteForceFeatureUnavailable(t *testing.T) {
	device := &Info{Packages: []Package{{Name: "other"}}}
	result := Generate(device, []Iface{{Name: "ether1"}}, &Settings{BruteForce: bruteSettings()}, time.Time{})
	if !result.OK || len(result.Skipped) != 1 || result.Skipped[0].ID != "bruteForce" || strings.Contains(result.Script, "mti-brute-jump") {
		t.Fatalf("unavailable feature must be skipped: %+v", result)
	}
}
