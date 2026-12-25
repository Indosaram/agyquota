// Package httpapi serves the exported agy OAuth token and a redacted pool quota view over HTTP/HTTPS with Bearer key auth.
package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"agyquota/internal/auth"
	"agyquota/internal/domain"
	"agyquota/internal/export"
	"agyquota/internal/pool"
	"agyquota/internal/store"
)

// Server serves /healthz and the authenticated /v1/token and /v1/pool endpoints.
type Server struct {
	Addr       string
	ExportPath string
	KeysPath   string
	Store      *store.Store
	TLSCert    string
	TLSKey     string
	Logf       func(format string, args ...any)
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Handler returns the HTTP handler for the token API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/v1/token", s.handleToken)
	mux.HandleFunc("/v1/pool", s.handlePool)
	return mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	}
}

func bearerToken(r *http.Request) string {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 7 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(hdr[7:])
}

func etagMatches(ifNoneMatch, etag string) bool {
	if strings.TrimSpace(ifNoneMatch) == "" {
		return false
	}
	for _, part := range strings.Split(ifNoneMatch, ",") {
		p := strings.TrimSpace(part)
		if p == "*" || p == etag || strings.TrimPrefix(p, "W/") == etag {
			return true
		}
	}
	return false
}

// authorizeGet enforces GET plus a valid Bearer key and writes the error response when it fails.
func (s *Server) authorizeGet(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	w.Header().Set("Cache-Control", "no-store")

	keys, err := auth.Load(s.KeysPath)
	if err != nil {
		s.logf("httpapi: load auth keys failed: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return false
	}
	if _, ok := auth.Verify(keys, bearerToken(r)); !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="agyquota"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

// handlePool returns every account's remaining quota and reset times without tokens or full emails.
func (s *Server) handlePool(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeGet(w, r) {
		return
	}
	stt, err := s.Store.LoadState()
	if err != nil {
		s.logf("httpapi: load state failed: %v", err)
		http.Error(w, "failed to read state", http.StatusInternalServerError)
		return
	}
	accounts, err := s.Store.ListAccounts()
	if err != nil {
		s.logf("httpapi: list accounts failed: %v", err)
		http.Error(w, "failed to read accounts", http.StatusInternalServerError)
		return
	}
	body, err := json.Marshal(pool.Build(stt, accounts, time.Now()))
	if err != nil {
		s.logf("httpapi: encode pool failed: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(body, '\n'))
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeGet(w, r) {
		return
	}

	data, err := export.Read(s.ExportPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "token not ready", http.StatusServiceUnavailable)
			return
		}
		s.logf("httpapi: read export token failed: %v", err)
		http.Error(w, "failed to read token", http.StatusInternalServerError)
		return
	}
	if err := domain.ValidateToken(data); err != nil {
		s.logf("httpapi: exported token invalid: %v", err)
		http.Error(w, "exported token invalid", http.StatusServiceUnavailable)
		return
	}

	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	w.Header().Set("ETag", etag)
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// ListenAndServe runs the HTTP/HTTPS server until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if strings.TrimSpace(s.Addr) == "" {
		return errors.New("http listen address is required")
	}
	if (s.TLSCert == "") != (s.TLSKey == "") {
		return errors.New("both --tls-cert and --tls-key must be set together")
	}

	srv := &http.Server{
		Addr:              s.Addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		var err error
		if s.TLSCert != "" {
			s.logf("httpapi: listening on https://%s", s.Addr)
			err = srv.ListenAndServeTLS(s.TLSCert, s.TLSKey)
		} else {
			s.logf("httpapi: listening on http://%s", s.Addr)
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", err)
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	}
}
