package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestBruteForceConfigHTTP(t *testing.T) {
	srv := newTestServer(t)
	body := `{"device":{"routeros":"7.15","packages":[{"name":"routeros"}]},"interfaces":[{"name":"ether1"}],"settings":{"bruteForce":{"enabled":true,"wan":"ether1","ports":"22,8291","trusted":"203.0.113.7/32","ban":"1d","acknowledged":true}}}`
	resp, err := http.Post(srv.URL+"/api/config", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result struct {
		OK     bool   `json:"ok"`
		Script string `json:"script"`
		Error  string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !result.OK || !strings.Contains(result.Script, "jump-target=mti-brute disabled=yes") {
		t.Fatalf("status=%d result=%+v", resp.StatusCode, result)
	}
}
