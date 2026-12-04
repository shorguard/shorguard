package store

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/tier"
)

func hs(id string, t tier.Tier, group string, at time.Time) *model.Handshake {
	return &model.Handshake{
		ID: id, Time: at, Protocol: model.ProtoTLS, Tier: t, SelectedGroup: group,
		Client: model.Endpoint{Kind: "pod", Namespace: "ml", Workload: "rag-api"},
		Server: model.Endpoint{Kind: "pod", Namespace: "ml", Workload: "vector-db", Port: 6333},
	}
}

func TestDedupeAndMixed(t *testing.T) {
	s := New("worker-1", "test")
	now := time.Now()
	if !s.Add(hs("a", tier.PQ, "X25519MLKEM768", now)) {
		t.Fatal("first add rejected")
	}
	if s.Add(hs("a", tier.PQ, "X25519MLKEM768", now)) {
		t.Fatal("duplicate accepted")
	}
	s.Add(hs("b", tier.Classical, "x25519", now.Add(time.Second)))

	edges := s.Edges()
	if len(edges) != 1 {
		t.Fatalf("edges = %d", len(edges))
	}
	e := edges[0]
	if e.Count != 2 || e.Worst != tier.Classical || e.Last != tier.Classical {
		t.Errorf("edge = %+v", e)
	}
	if e.Findings[model.FindingMixedTiers] == 0 {
		t.Errorf("mixed_tiers not flagged: %v", e.Findings)
	}
}

func TestRecentOrderAndWrap(t *testing.T) {
	s := New("n", "v")
	now := time.Now()
	for i := 0; i < recentCap+5; i++ {
		s.Add(hs(fmt.Sprint(i), tier.PQ, "X25519MLKEM768", now.Add(time.Duration(i)*time.Millisecond)))
	}
	r := s.Recent(3)
	if len(r) != 3 || r[0].ID != fmt.Sprint(recentCap+4) || r[2].ID != fmt.Sprint(recentCap+2) {
		t.Errorf("recent = %s %s %s", r[0].ID, r[1].ID, r[2].ID)
	}
}

func TestMetrics(t *testing.T) {
	s := New("n", "v")
	s.Add(hs("a", tier.PQ, "X25519MLKEM768", time.Now()))
	rec := httptest.NewRecorder()
	s.Handler(nil).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `group="X25519MLKEM768",tier="PQ"} 1`) {
		t.Errorf("metrics missing series:\n%s", body)
	}
}
