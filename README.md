# betx-kit

[![CI](https://github.com/andynghi/betx-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/andynghi/betx-kit/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/andynghi/betx-kit.svg)](https://pkg.go.dev/github.com/andynghi/betx-kit)
[![Go Version](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Production-grade, zero-ORM Go foundation primitives designed for financial ledgers, betting exchanges, and low-latency real-time backend systems.

Built around five engineering principles:

1. **Zero floating-point math on money paths** — fixed-point decimals with explicit currency units and betting liability arithmetic.
2. **Deterministic time by construction** — injectable UTC clock interface so financial replays, settlements, and TTL expiry tests never flake.
3. **Database-agnostic transaction & outbox contracts** — eliminate dual-write bugs without coupling shared primitives to any ORM or driver.
4. **Stdlib-first HTTP & race-free real-time fan-out** — Go 1.22+ `net/http` `ServeMux` composability, RFC 9457 Problem Details, and non-blocking WebSocket hubs with slow-consumer eviction.
5. **Observability built in** — context-propagated `log/slog`, OpenTelemetry tracing, and Prometheus HTTP metrics with minimal dependencies.

---

## Packages

| Package | Purpose | Key Primitives |
| :--- | :--- | :--- |
| [`money`](./money) | Fixed-point monetary & betting odds arithmetic | `Money`, `Currency`, `Odds`, `BackProfit`, `BackPayout`, `LayLiability`, `ImpliedProbability` |
| [`clock`](./clock) | Deterministic UTC time abstraction | `Clock`, `NewSystem()`, `NewFake(t)` (`Advance`, `Set`, `After`) |
| [`apperr`](./apperr) | Canonical domain error taxonomy & RFC 9457 encoding | `Code`, `Error`, `FromError`, `IsCode`, `Problem`, `ToProblem` |
| [`idempotency`](./idempotency) | Atomic idempotency guard & HTTP replay middleware | `Store`, `MemoryStore`, `HashRequest`, `Middleware` |
| [`tx`](./tx) | Transaction boundary & transactional outbox relay | `Manager`, `OutboxEvent`, `OutboxStore`, `Publisher`, `OutboxRelay` |
| [`observe`](./observe) | Context-aware logging, tracing & Prometheus metrics | `NewLogger`, `InitTracer`, `HTTPMetrics`, `WithRequestID`, `WithActorID` |
| [`httpkit`](./httpkit) | Composable stdlib `net/http` middleware & server runner | `Chain`, `RequestID`, `Recover`, `AccessLog`, `CORS`, `DecodeJSON`, `WriteError`, `RunServer` |
| [`ws`](./ws) | Topic-partitioned real-time WebSocket hub | `Hub`, `HubConfig`, `ServeWS`, `Publish`, `Broadcast`, `Stats` |
| [`alert`](./alert) | Dual-transport Telegram/Log API alerting & incident cooldowns | `TelegramNotifier`, `LogAPINotifier`, `CooldownGuard`, `AsyncDispatcher`, `ScrubText`, `FingerprintIncident` |
| [`fealert`](./fealert) | Zero-noise browser JS error receiver & flood circuit-breakers | `Handler`, `SignRollingToken`, `VerifyOrigin`, `ShouldDropNoise`, `BuildDedupKey` |

---

## Installation

```bash
go get github.com/andynghi/betx-kit@v0.2.0
```

Requires **Go 1.25+**.

---

## Quick Examples

### 1. Fixed-Point Money & Exchange Liability (`money`)

```go
stake := money.MustFromString("250.00", money.CurrencyUSD)
odds := money.MustOdds("3.40")

// Back bet profit: stake * (odds - 1) = 600.00 USD
backProfit, err := odds.BackProfit(stake)

// Lay bet liability: backerStake * (odds - 1) = 600.00 USD
layLiability, err := odds.LayLiability(stake)
```

### 2. RFC 9457 Errors & Strict HTTP Pipeline (`apperr` + `httpkit` + `idempotency`)

```go
mux := http.NewServeMux()
mux.HandleFunc("POST /v1/orders", func(w http.ResponseWriter, r *http.Request) {
    req, err := httpkit.DecodeJSON[PlaceOrderReq](r, 1<<20)
    if err != nil {
        httpkit.WriteError(w, r, err)
        return
    }
    if req.Stake == "" {
        httpkit.WriteError(w, r, apperr.InvalidArgument("stake is required"))
        return
    }
    httpkit.WriteJSON(w, http.StatusCreated, map[string]string{"status": "accepted"})
})

store := idempotency.NewMemoryStore(clock.NewSystem())
handler := httpkit.Chain(
    mux,
    httpkit.RequestID(),
    httpkit.Recover(logger),
    httpkit.AccessLog(logger),
    idempotency.Middleware(store, 24*time.Hour),
)
```

### 3. Topic Fan-Out WebSocket Hub with Slow-Consumer Eviction (`ws`)

```go
hub := ws.NewHub(ws.HubConfig{
    SendBufferSize: 64,
    Logger:         logger,
})
go hub.Run(ctx)

// Upgrade and auto-subscribe to a race orderbook topic
mux.HandleFunc("GET /ws/races/{id}", func(w http.ResponseWriter, r *http.Request) {
    hub.ServeWS(w, r, "race:"+r.PathValue("id"))
})

// Non-blocking fan-out: a slow client is evicted rather than stalling other subscribers
hub.Publish("race:hk-st-r1", payload)
```

---

## Verification

```bash
make verify
```

Runs `go vet`, `golangci-lint` (v2), `go test -race -covermode=atomic ./...`, and package benchmarks.

---

## Design Notes

- **Why no ORM dependency in `betx-kit`?** Shared platform packages should never force downstream services into a specific database driver or ORM. `tx.Manager` and `tx.OutboxStore` define narrow interfaces implemented in each service's infrastructure adapter.
- **Why `shopspring/decimal` instead of integer minor units alone?** Betting exchanges multiply stakes by decimal odds (e.g. `1.87`, `3.45`) and compute fractional commission/pro-rata splits across multi-currency markets (`USD`, `USDT`, `SGD`). Exact arbitrary-precision decimal arithmetic avoids intermediate truncation drift while guaranteeing zero binary float error.
- **Why slow-consumer eviction in `ws.Hub`?** In live market feeds, blocking a broadcaster goroutine on one stalled mobile TCP socket causes head-of-line blocking for every connected trader. Bounded per-client send buffers with immediate eviction keep tail latency predictable.

## License

[MIT](LICENSE)
