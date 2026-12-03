package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"nanmonee/node/internal/unlock"
)

func TestWorkerCheckUnlockRunsOncePerTaskAndDoesNotPolluteError(t *testing.T) {
	var (
		mu        sync.Mutex
		taskCalls int
		reports   []unlock.Report
		shouldRun = true
		taskID    = "req:1796288800"
	)

	panelServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/node/v1/unlock":
			mu.Lock()
			taskCalls++
			run := shouldRun
			id := taskID
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"should_run": run,
				"protocol":   unlock.Protocol,
				"task_id":    id,
				"services":   []string{"google", "facebook"},
				"families":   []string{"ipv4"},
				"timeout_ms": 2000,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/node/v1/unlock":
			var rep unlock.Report
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				t.Errorf("decode unlock report: %v", err)
			}
			mu.Lock()
			reports = append(reports, rep)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true, "reason": nil})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(panelServer.Close)

	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ip4":
			_, _ = w.Write([]byte("1.1.1.1"))
		case "/google-search":
			_, _ = w.Write([]byte(`<html>"gl":"US"</html>`))
		case "/facebook":
			_, _ = w.Write([]byte(`{"country_code":"US"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(probeSrv.Close)

	engine, _ := newTestWorker(t, panelServer)
	done := make(chan struct{}, 2)
	engine.unlockDone = done
	engine.unlock = &unlock.Checker{
		AgentVersion: "0.19.0",
		Concurrency:  2,
		Endpoints: unlock.Endpoints{
			EgressIPv4:   probeSrv.URL + "/ip4",
			GoogleSearch: probeSrv.URL + "/google-search",
			GoogleHome:   probeSrv.URL + "/google-search",
			FacebookHome: probeSrv.URL + "/facebook",
		},
		ClientFactory: func(_ string, timeout time.Duration, _ bool) *http.Client {
			return &http.Client{Timeout: timeout, Transport: probeSrv.Client().Transport}
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := engine.checkUnlock(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("timed out waiting for async unlock check")
	}

	// Same task_id must not re-run.
	if err := engine.checkUnlock(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	gotReports := len(reports)
	gotTaskCalls := taskCalls
	mu.Unlock()
	if gotTaskCalls != 2 {
		t.Fatalf("taskCalls = %d, want 2", gotTaskCalls)
	}
	if gotReports != 1 {
		t.Fatalf("reports = %d, want 1", gotReports)
	}
	if obs := engine.Observation(); obs.LastError != "" {
		t.Fatalf("unexpected worker error: %q", obs.LastError)
	}
}

func TestWorkerCheckUnlockIgnoresLegacyPanel404WithoutError(t *testing.T) {
	panelServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.NotFound(w, nil)
	}))
	t.Cleanup(panelServer.Close)

	engine, _ := newTestWorker(t, panelServer)
	if err := engine.checkUnlock(context.Background()); err == nil {
		t.Fatal("expected error on 404")
	}
	if obs := engine.Observation(); obs.LastError != "" {
		t.Fatalf("404 from legacy panel must not set worker LastError, got %q", obs.LastError)
	}
}
