package idempotency_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andynghi/betx-kit/apperr"
	"github.com/andynghi/betx-kit/clock"
	"github.com/andynghi/betx-kit/httpkit"
	"github.com/andynghi/betx-kit/idempotency"
)

func TestHashRequestDeterministic(t *testing.T) {
	t.Parallel()

	h1 := idempotency.HashRequest(http.MethodPost, "/v1/orders", []byte(`{"amount":100}`))
	h2 := idempotency.HashRequest(http.MethodPost, "/v1/orders", []byte(`{"amount":100}`))
	h3 := idempotency.HashRequest(http.MethodPost, "/v1/orders", []byte(`{"amount":200}`))
	h4 := idempotency.HashRequest(http.MethodPost, "/v1/order", []byte(`s{"amount":100}`))

	if h1 != h2 {
		t.Fatalf("identical requests produced different hashes: %s vs %s", h1, h2)
	}
	if h1 == h3 {
		t.Fatalf("different bodies produced identical hash: %s", h1)
	}
	if h1 == h4 {
		t.Fatalf("boundary ambiguity produced identical hash: %s", h1)
	}
}

func TestMiddlewareReplayConflictExpiryAndRetryOn5xx(t *testing.T) {
	t.Parallel()

	fakeClk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	store := idempotency.NewMemoryStore(fakeClk)

	var calls atomic.Int32
	var returnServerErr atomic.Bool

	handler := idempotency.Middleware(store, 5*time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if returnServerErr.Load() {
			httpkit.WriteError(w, r, apperr.Internal("db down"))
			return
		}
		httpkit.WriteJSON(w, http.StatusCreated, map[string]any{
			"order_id": "ord-1",
			"attempt":  n,
		})
	}))

	// 1. Pass-through without Idempotency-Key.
	reqNoKey := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(`{"stake":10}`))
	recNoKey := httptest.NewRecorder()
	handler.ServeHTTP(recNoKey, reqNoKey)
	if recNoKey.Code != http.StatusCreated || calls.Load() != 1 {
		t.Fatalf("no-key request: status=%d calls=%d", recNoKey.Code, calls.Load())
	}

	// 2. Non-mutating GET passes through even with Idempotency-Key.
	reqGet := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	reqGet.Header.Set(idempotency.HeaderKey, "get-key")
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)
	if calls.Load() != 2 {
		t.Fatalf("GET should pass through, calls=%d", calls.Load())
	}

	// 3. First POST with Idempotency-Key executes and caches.
	req1 := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(`{"stake":50}`))
	req1.Header.Set(idempotency.HeaderKey, "key-1")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("first status = %d, want 201", rec1.Code)
	}
	if rec1.Header().Get(idempotency.HeaderReplayed) != "" {
		t.Fatalf("first response should not have Idempotency-Replayed header")
	}

	// 4. Duplicate POST with same key & payload replays without executing handler.
	req2 := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(`{"stake":50}`))
	req2.Header.Set(idempotency.HeaderKey, "key-1")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("replayed status = %d, want 201", rec2.Code)
	}
	if rec2.Header().Get(idempotency.HeaderReplayed) != "true" {
		t.Fatalf("expected Idempotency-Replayed: true")
	}
	if rec2.Body.String() != rec1.Body.String() {
		t.Fatalf("replayed body = %s, want %s", rec2.Body.String(), rec1.Body.String())
	}
	if calls.Load() != 3 {
		t.Fatalf("handler executed on replay: calls = %d, want 3", calls.Load())
	}

	// 5. Same key with different payload returns 409 IDEMPOTENCY_CONFLICT.
	reqConflict := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(`{"stake":999}`))
	reqConflict.Header.Set(idempotency.HeaderKey, "key-1")
	recConflict := httptest.NewRecorder()
	handler.ServeHTTP(recConflict, reqConflict)
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("conflict status = %d, want 409", recConflict.Code)
	}
	var prob apperr.Problem
	if err := json.Unmarshal(recConflict.Body.Bytes(), &prob); err != nil {
		t.Fatalf("unmarshal problem: %v", err)
	}
	if prob.Code != apperr.CodeIdempotencyConflict {
		t.Fatalf("problem code = %s, want %s", prob.Code, apperr.CodeIdempotencyConflict)
	}

	// 6. After TTL expiry, key can be reused and executes fresh.
	fakeClk.Advance(6 * time.Minute)
	reqExpired := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(`{"stake":999}`))
	reqExpired.Header.Set(idempotency.HeaderKey, "key-1")
	recExpired := httptest.NewRecorder()
	handler.ServeHTTP(recExpired, reqExpired)
	if recExpired.Code != http.StatusCreated || calls.Load() != 4 {
		t.Fatalf("after expiry: status=%d calls=%d", recExpired.Code, calls.Load())
	}

	// 7. 5xx response aborts the key so client can retry safely.
	returnServerErr.Store(true)
	req500 := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(`{"stake":75}`))
	req500.Header.Set(idempotency.HeaderKey, "key-retry")
	rec500 := httptest.NewRecorder()
	handler.ServeHTTP(rec500, req500)
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec500.Code)
	}

	returnServerErr.Store(false)
	reqRetry := httptest.NewRequest(http.MethodPost, "/v1/orders", strings.NewReader(`{"stake":75}`))
	reqRetry.Header.Set(idempotency.HeaderKey, "key-retry")
	recRetry := httptest.NewRecorder()
	handler.ServeHTTP(recRetry, reqRetry)
	if recRetry.Code != http.StatusCreated {
		t.Fatalf("retry after 5xx status = %d, want 201", recRetry.Code)
	}
	if recRetry.Header().Get(idempotency.HeaderReplayed) != "" {
		t.Fatalf("retry after 5xx should execute fresh, not replay")
	}
}

func TestMiddlewareInProgressConflict(t *testing.T) {
	t.Parallel()

	store := idempotency.NewMemoryStore(clock.NewSystem())
	entered := make(chan struct{})
	release := make(chan struct{})

	handler := idempotency.Middleware(store, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		httpkit.WriteJSON(w, http.StatusOK, map[string]string{"status": "done"})
	}))

	var wg sync.WaitGroup
	wg.Add(1)
	rec1 := httptest.NewRecorder()
	go func() {
		defer wg.Done()
		req1 := httptest.NewRequest(http.MethodPost, "/v1/bets", strings.NewReader(`{"id":1}`))
		req1.Header.Set(idempotency.HeaderKey, "in-flight-key")
		handler.ServeHTTP(rec1, req1)
	}()

	<-entered

	req2 := httptest.NewRequest(http.MethodPost, "/v1/bets", strings.NewReader(`{"id":1}`))
	req2.Header.Set(idempotency.HeaderKey, "in-flight-key")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusConflict {
		t.Fatalf("concurrent duplicate status = %d, want 409", rec2.Code)
	}
	var prob apperr.Problem
	if err := json.Unmarshal(rec2.Body.Bytes(), &prob); err != nil {
		t.Fatalf("unmarshal conflict problem: %v", err)
	}
	if prob.Code != apperr.CodeConflict {
		t.Fatalf("problem code = %s, want %s", prob.Code, apperr.CodeConflict)
	}

	close(release)
	wg.Wait()

	if rec1.Code != http.StatusOK {
		t.Fatalf("original request status = %d, want 200", rec1.Code)
	}
}
