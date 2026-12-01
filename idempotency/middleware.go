package idempotency

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/andynghi/betx-kit/apperr"
	"github.com/andynghi/betx-kit/httpkit"
)

// Middleware enforces idempotency on mutating HTTP methods (POST, PUT, PATCH,
// DELETE) whenever the Idempotency-Key request header is supplied.
func Middleware(store Store, ttl time.Duration) httpkit.Middleware {
	if store == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isMutatingMethod(r.Method) {
				next.ServeHTTP(w, r)
				return
			}

			key := strings.TrimSpace(r.Header.Get(HeaderKey))
			if key == "" {
				next.ServeHTTP(w, r)
				return
			}

			var bodyBytes []byte
			if r.Body != nil {
				var err error
				bodyBytes, err = io.ReadAll(r.Body)
				_ = r.Body.Close()
				if err != nil {
					httpkit.WriteError(w, r, apperr.InvalidArgument("failed to read request body").WithCause(err))
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			}

			targetPath := r.URL.Path
			if r.URL.RawQuery != "" {
				targetPath = targetPath + "?" + r.URL.RawQuery
			}
			reqHash := HashRequest(r.Method, targetPath, bodyBytes)

			existing, acquired, err := store.Acquire(r.Context(), key, reqHash, ttl)
			if err != nil {
				httpkit.WriteError(w, r, err)
				return
			}

			if !acquired {
				handleExistingRecord(w, r, existing, reqHash)
				return
			}

			bufW := newBufferedResponseWriter()
			settled := false
			defer func() {
				if !settled {
					_ = store.Abort(context.WithoutCancel(r.Context()), key)
				}
			}()

			next.ServeHTTP(bufW, r)

			status := bufW.status
			if !bufW.wroteHeader {
				status = http.StatusOK
			}
			contentType := bufW.header.Get("Content-Type")
			respBody := bufW.body.Bytes()

			storeCtx := context.WithoutCancel(r.Context())
			if status >= http.StatusInternalServerError {
				_ = store.Abort(storeCtx, key)
			} else {
				_ = store.Complete(storeCtx, key, status, contentType, respBody, ttl)
			}
			settled = true

			copyHeaders(w.Header(), bufW.header)
			w.WriteHeader(status)
			_, _ = w.Write(respBody)
		})
	}
}

func handleExistingRecord(w http.ResponseWriter, r *http.Request, existing *Record, reqHash string) {
	if existing == nil {
		httpkit.WriteError(w, r, apperr.Internal("idempotency store returned nil record"))
		return
	}
	if existing.RequestHash != reqHash {
		httpkit.WriteError(w, r, apperr.IdempotencyConflict("Idempotency-Key already used with a different request"))
		return
	}
	if existing.Status == StatusInProgress {
		httpkit.WriteError(w, r, apperr.Conflict("request with this Idempotency-Key is already in progress"))
		return
	}

	w.Header().Set(HeaderReplayed, "true")
	if existing.ContentType != "" {
		w.Header().Set("Content-Type", existing.ContentType)
	}
	status := existing.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(existing.Body)
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		cp := make([]string, len(vals))
		copy(cp, vals)
		dst[k] = cp
	}
}

type bufferedResponseWriter struct {
	header      http.Header
	body        bytes.Buffer
	status      int
	wroteHeader bool
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{
		header: make(http.Header),
		status: http.StatusOK,
	}
}

func (b *bufferedResponseWriter) Header() http.Header {
	return b.header
}

func (b *bufferedResponseWriter) WriteHeader(code int) {
	if !b.wroteHeader {
		b.status = code
		b.wroteHeader = true
	}
}

func (b *bufferedResponseWriter) Write(p []byte) (int, error) {
	if !b.wroteHeader {
		b.status = http.StatusOK
		b.wroteHeader = true
	}
	return b.body.Write(p)
}
