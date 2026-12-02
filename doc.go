// Package betxkit provides production-grade Go foundation primitives for
// financial, trading, and real-time betting exchange services.
//
// Each subpackage is deliberately small, cohesive, and free of ORM or framework
// lock-in:
//
//   - money: immutable fixed-point monetary values and decimal betting odds.
//   - clock: injectable UTC clock and deterministic fake clock for replays.
//   - apperr: canonical domain errors with RFC 9457 Problem Details encoding.
//   - idempotency: atomic idempotency key guard and HTTP middleware.
//   - tx: database-agnostic transaction manager and transactional outbox relay.
//   - observe: context-aware slog logging, OpenTelemetry tracing, and Prometheus metrics.
//   - httpkit: composable stdlib net/http middleware, strict JSON I/O, and graceful server lifecycle.
//   - ws: race-free, topic-partitioned WebSocket fan-out hub with slow-consumer eviction.
//   - alert: dual-transport Telegram/Log API alerting, PII/secret scrubbing, and send-then-mark incident cooldowns.
//   - fealert: zero-noise browser JS exception receiver with 12h rolling HMAC, proxy-safe origin guards, and flood circuit-breakers.
package betxkit
