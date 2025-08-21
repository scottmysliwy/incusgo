package incusgo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

// Client is a thin Incus REST client with mTLS support.
// It mirrors the behavior of Python incus/base.py IncusAPI.
type Client struct {
	BaseURL *url.URL
	HTTP    *http.Client
	Project string
	TLSConf *tls.Config
}

// Config for creating a Client.
type Config struct {
	BaseURL      string // e.g. https://incus.example:8443
	ClientCert   string // path to client certificate PEM
	ClientKey    string // path to client key PEM
	CACert       string // optional custom CA bundle (PEM). If empty, system roots.
	InsecureSkip bool   // if true, skip TLS verification (like verify=False)
	Project      string // default "default"
	Timeout      time.Duration
}

// NewClient constructs an Incus Client with TLS settings.
func NewClient(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" {
		return nil, errors.New("BaseURL is required")
	}
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("parse base url: %w", err)
	}

	cert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("load client cert/key: %w", err)
	}

	rootCAs, err := loadRootCAs(cfg.CACert)
	if err != nil {
		return nil, err
	}

	tlsConf := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		RootCAs:            rootCAs,
		InsecureSkipVerify: cfg.InsecureSkip,
	}
	tr := &http.Transport{TLSClientConfig: tlsConf}
	to := cfg.Timeout
	if to == 0 {
		to = 60 * time.Second
	}
	cli := &http.Client{Transport: tr, Timeout: to}
	proj := cfg.Project
	if proj == "" {
		proj = "default"
	}
	return &Client{BaseURL: u, HTTP: cli, Project: proj, TLSConf: tlsConf}, nil
}

func loadRootCAs(caPath string) (*x509.CertPool, error) {
	if caPath == "" {
		return nil, nil // use system default
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if ok := pool.AppendCertsFromPEM(pem); !ok {
		return nil, errors.New("failed to parse CA bundle")
	}
	return pool, nil
}

// do issues an HTTP request and returns the response. Non-2xx -> error including body preview.
func (c *Client) do(ctx context.Context, method, endpoint string, body io.Reader, headers map[string]string) (*http.Response, error) {
    u := *c.BaseURL
    // Support endpoints with query string, e.g. "/1.0/instances?project=default"
    ep := endpoint
    q := ""
    if i := strings.Index(ep, "?"); i >= 0 {
        q = ep[i+1:]
        ep = ep[:i]
    }
    u.Path = path.Join(c.BaseURL.Path, ep)
    u.RawQuery = q
    req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
    if err != nil { return nil, err }
    for k, v := range headers { req.Header.Set(k, v) }
    resp, err := c.HTTP.Do(req)
    if err != nil { return nil, err }
    if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s %s -> %d\n%s", method, u.String(), resp.StatusCode, string(b))
	}
	return resp, nil
}

// getJSON helper unmarshals JSON responses.
func (c *Client) getJSON(ctx context.Context, endpoint string, out any) error {
	resp, err := c.do(ctx, http.MethodGet, endpoint, nil, nil)
	if err != nil { return err }
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

// postJSON helper posts JSON and decodes JSON response.
func (c *Client) postJSON(ctx context.Context, endpoint string, payload any, out any) error {
	b, err := json.Marshal(payload)
	if err != nil { return err }
	h := map[string]string{"Content-Type": "application/json"}
	resp, err := c.do(ctx, http.MethodPost, endpoint, strings.NewReader(string(b)), h)
	if err != nil { return err }
	defer resp.Body.Close()
	if out == nil { return nil }
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) putJSON(ctx context.Context, endpoint string, payload any, out any) error {
	b, err := json.Marshal(payload)
	if err != nil { return err }
	h := map[string]string{"Content-Type": "application/json"}
	resp, err := c.do(ctx, http.MethodPut, endpoint, strings.NewReader(string(b)), h)
	if err != nil { return err }
	defer resp.Body.Close()
	if out == nil { return nil }
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) delete(ctx context.Context, endpoint string) error {
	resp, err := c.do(ctx, http.MethodDelete, endpoint, nil, nil)
	if err != nil { return err }
	defer resp.Body.Close()
	return nil
}
