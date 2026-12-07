package mikrotik

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// BruteForceSettings controls an optional, IPv4 input-only connection heuristic.
type BruteForceSettings struct {
	Enabled      bool   `json:"enabled"`
	WAN          string `json:"wan"`
	Ports        string `json:"ports"`
	Trusted      string `json:"trusted"`
	Ban          string `json:"ban"`
	Acknowledged bool   `json:"acknowledged"`
}

func brutePorts(raw string) ([]string, error) {
	parts := splitList(raw)
	if len(parts) == 0 || len(parts) > 8 {
		return nil, fmt.Errorf("укажите от 1 до 8 TCP-портов через запятую")
	}
	seen := map[int]bool{}
	var result []string
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 65535 || seen[n] || strings.Trim(part, "0123456789") != "" {
			return nil, fmt.Errorf("некорректный или повторный TCP-порт: %q", part)
		}
		seen[n] = true
		result = append(result, strconv.Itoa(n))
	}
	return result, nil
}

func validateBruteForce(s BruteForceSettings, ifaces []Iface, settings *Settings) []string {
	var errs []string
	if settings.WAN.Enabled || settings.PortForward.Enabled || settings.Backup.Enabled || settings.GeoNAT.Enabled || settings.Security.Enabled || settings.LAN.Enabled || settings.DHCP.Enabled || settings.DNS.Enabled || settings.NTP.Enabled || settings.PPPoE.Enabled || settings.WiFi.Enabled || settings.WGServer.Enabled || settings.WGClient.Enabled || settings.OpenVPN.Enabled || settings.PPTP.Enabled || settings.OVPNCertificates.Enabled {
		errs = append(errs, "Антибрутфорс: выключите остальные разделы и используйте отдельный скрипт")
	}
	if !s.Acknowledged {
		errs = append(errs, "Антибрутфорс: подтвердите резервную копию и аварийный доступ")
	}
	found := false
	for _, i := range ifaces {
		if i.Name == s.WAN && !i.Disabled {
			found = true
		}
	}
	if !found {
		errs = append(errs, "Антибрутфорс: выберите существующий включённый WAN-интерфейс")
	}
	if _, err := brutePorts(s.Ports); err != nil {
		errs = append(errs, "Антибрутфорс: "+err.Error())
	}
	if s.Ban != "1h" && s.Ban != "1d" && s.Ban != "1w" {
		errs = append(errs, "Антибрутфорс: выберите время блокировки")
	}
	trusted := splitList(s.Trusted)
	if len(trusted) == 0 || len(trusted) > 4 {
		errs = append(errs, "Антибрутфорс: укажите 1–4 доверенных IPv4/CIDR")
	}
	for _, value := range trusted {
		ip := net.ParseIP(value)
		if ip != nil && ip.To4() != nil && !strings.Contains(value, ":") {
			continue
		}
		ip, block, err := net.ParseCIDR(value)
		if err != nil || ip.To4() == nil || strings.Contains(value, ":") {
			errs = append(errs, "Антибрутфорс: неверный IPv4/CIDR: "+value)
			continue
		}
		ones, _ := block.Mask.Size()
		if ones == 0 {
			errs = append(errs, "Антибрутфорс: доверенная сеть /0 недопустима")
		}
	}
	return errs
}

func writeBruteForce(b *strings.Builder, s BruteForceSettings) {
	ports, _ := brutePorts(s.Ports)
	section(b, "IP / Firewall", "Антибрутфорс: новые TCP-соединения к роутеру")
	b.WriteString("# IPv4 input, только выбранный WAN и TCP-порты. Это не счётчик неудачных входов.\n")
	b.WriteString("# Сначала сохраните backup и откройте WinBox Safe Mode; переход создаётся ОТКЛЮЧЁННЫМ.\n")
	b.WriteString(":if ([:len [/ip firewall filter find where comment~\"^mti-brute-\"]] > 0 || [:len [/ip firewall filter find where chain=\"mti-brute\"]] > 0 || [:len [/ip firewall address-list find where list~\"^mti-brute-\"]] > 0) do={ :error \"mti brute objects already exist; stop\" }\n")
	for n, trusted := range splitList(s.Trusted) {
		fmt.Fprintf(b, "/ip firewall filter add chain=mti-brute src-address=%s action=return comment=%s\n", rosQuote(trusted), rosQuote(fmt.Sprintf("mti-brute-trusted-%d", n)))
	}
	// Reverse stage order ensures a newly added list member cannot advance twice in one traversal.
	b.WriteString("/ip firewall filter add chain=mti-brute src-address-list=mti-brute-3 action=add-src-to-address-list address-list=mti-brute-block address-list-timeout=" + s.Ban + " comment=\"mti-brute-ban\"\n")
	b.WriteString("/ip firewall filter add chain=mti-brute src-address-list=mti-brute-block action=drop comment=\"mti-brute-drop\"\n")
	b.WriteString("/ip firewall filter add chain=mti-brute src-address-list=mti-brute-2 action=add-src-to-address-list address-list=mti-brute-3 address-list-timeout=1h comment=\"mti-brute-stage3\"\n")
	b.WriteString("/ip firewall filter add chain=mti-brute src-address-list=mti-brute-1 action=add-src-to-address-list address-list=mti-brute-2 address-list-timeout=15m comment=\"mti-brute-stage2\"\n")
	b.WriteString("/ip firewall filter add chain=mti-brute action=add-src-to-address-list address-list=mti-brute-1 address-list-timeout=5m comment=\"mti-brute-stage1\"\n")
	b.WriteString("/ip firewall filter add chain=mti-brute action=return comment=\"mti-brute-return\"\n")
	fmt.Fprintf(b, "/ip firewall filter add chain=input %s protocol=tcp dst-port=%s connection-state=new tcp-flags=syn action=jump jump-target=mti-brute disabled=yes comment=\"mti-brute-jump\"\n", attr("in-interface", s.WAN), strings.Join(ports, ","))
	b.WriteString("/ip firewall filter move [find where comment=\"mti-brute-jump\"] destination=0\n")
	b.WriteString("# Проверьте правила, затем отдельно включите переход в Safe Mode:\n# /ip firewall filter enable [find where comment=\"mti-brute-jump\"]\n")
}
