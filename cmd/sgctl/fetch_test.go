package main

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestAgentPodScheme(t *testing.T) {
	// A rolling upgrade: one agent on TLS, one still on plain HTTP.
	pods, err := parseAgentPods([]byte(`{"items":[
		{"metadata":{"name":"new"},"spec":{"containers":[{"ports":[{"name":"https","containerPort":9477}]}]}},
		{"metadata":{"name":"old"},"spec":{"containers":[{"ports":[{"name":"http","containerPort":9477}]}]}}]}`), 9477)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/api/v1/namespaces/sg/pods/https:new:9477/proxy/v1/connections",
		"/api/v1/namespaces/sg/pods/old:9477/proxy/v1/connections",
	}
	if len(pods) != len(want) {
		t.Fatalf("got %d pods", len(pods))
	}
	for i, p := range pods {
		if got := p.proxyPath("sg", 9477, "/v1/connections"); got != want[i] {
			t.Errorf("got %s, want %s", got, want[i])
		}
	}
}

func TestAgentURLVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("{}")) }))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		src source
		ok  bool
	}{
		"verified by default":  {source{}, false},
		"with -agent-ca":       {source{agentCA: ca}, true},
		"with -agent-insecure": {source{insecure: true}, true},
	} {
		c.src.agentURLs = srv.URL
		err := c.src.fetch("/", func(string, []byte) error { return nil })
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// fakeKubectl puts a kubectl on PATH that lists two agents and can only read
// the ones named in readable.
func fakeKubectl(t *testing.T, readable string) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  *"get pods"*) echo '{"items":[{"metadata":{"name":"agent-a"}},{"metadata":{"name":"agent-b"}}]}' ;;
  *` + readable + `*) echo '{"edges":[]}' ;;
  *) echo "the server is currently unable to handle the request" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestUnreadableAgents(t *testing.T) {
	fakeKubectl(t, "agent-a")
	if err := cmdMap(nil); err != nil {
		t.Errorf("map with one readable agent: %v", err)
	}
	if err := cmdMap([]string{"-min-tier", "PQ"}); err == nil {
		t.Error("-min-tier passed with an unreadable agent")
	}
	fakeKubectl(t, "none")
	if err := cmdMap(nil); err == nil {
		t.Error("map passed with no readable agent")
	}
}
