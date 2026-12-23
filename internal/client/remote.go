package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultHTTPTimeout = 10 * time.Second
	maxRemoteTokenSize = 1 << 20 // 1 MiB
)

// defaultHTTPClient is reused across polls so keep-alive connections are pooled.
var defaultHTTPClient = &http.Client{Timeout: defaultHTTPTimeout}

// NormalizeServerURL validates and normalizes a remote agyquota server URL.
// It accepts either a base URL (https://host:port) or a full /v1/token URL.
func NormalizeServerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("server URL is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("parse server URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("invalid server URL scheme %q (want http or https)", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("server URL host is required")
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(u.Path, "/v1/token") {
		u.Path += "/v1/token"
	}
	return u.String(), nil
}

// FetchRemoteToken fetches the exported OAuth token from a remote agyquota HTTP server.
// When ifNoneMatch matches the server ETag, it returns (nil, etag, true, nil).
func FetchRemoteToken(ctx context.Context, httpClient *http.Client, serverURL, apiKey, ifNoneMatch string) (data []byte, etag string, notModified bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint, err := NormalizeServerURL(serverURL)
	if err != nil {
		return nil, "", false, err
	}
	if strings.TrimSpace(apiKey) == "" {
		return nil, "", false, errors.New("api key is required for remote server")
	}
	if httpClient == nil {
		httpClient = defaultHTTPClient
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", false, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(ifNoneMatch) != "" {
		req.Header.Set("If-None-Match", strings.TrimSpace(ifNoneMatch))
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, "", false, fmt.Errorf("request remote token: %w", err)
	}
	defer resp.Body.Close()

	respETag := strings.TrimSpace(resp.Header.Get("ETag"))
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, respETag, true, nil
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteTokenSize+1))
		if err != nil {
			return nil, "", false, fmt.Errorf("read remote token response: %w", err)
		}
		if len(body) > maxRemoteTokenSize {
			return nil, "", false, errors.New("remote token response exceeds 1 MiB limit")
		}
		return body, respETag, false, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, "", false, fmt.Errorf("remote server rejected api key (%s)", resp.Status)
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		msgStr := strings.TrimSpace(string(msg))
		if msgStr != "" {
			return nil, "", false, fmt.Errorf("remote server returned %s: %s", resp.Status, msgStr)
		}
		return nil, "", false, fmt.Errorf("remote server returned %s", resp.Status)
	}
}
