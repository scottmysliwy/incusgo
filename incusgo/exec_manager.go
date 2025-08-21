package incusgo

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// ExecManager mirrors Python incus/ExecManager.py

type ExecManager struct{ *Client }

type execRequest struct {
	Command          []string          `json:"command"`
	WaitForWebsocket bool              `json:"wait-for-websocket"`
	Interactive      bool              `json:"interactive"`
	Environment      map[string]string `json:"environment,omitempty"`
	RecordOutput     bool              `json:"record-output,omitempty"`
}

type opResp struct {
	Operation string          `json:"operation"`
	Metadata  json.RawMessage `json:"metadata"`
}

// Exec starts a non-websocket exec. If recordOutput is true, Incus will persist stdout/stderr under /logs/exec-output.
func (m *ExecManager) Exec(ctx context.Context, instance string, command []string, interactive bool, env map[string]string, recordOutput bool) (*opResp, error) {
	payload := execRequest{Command: command, WaitForWebsocket: false, Interactive: interactive, Environment: env}
	if recordOutput { payload.RecordOutput = true }
	var out opResp
	if err := m.postJSON(ctx, "/1.0/instances/"+instance+"/exec?project="+m.Project, payload, &out); err != nil { return nil, err }
	return &out, nil
}

// ListExecOutputFiles lists the exec-output files for an instance.
func (m *ExecManager) ListExecOutputFiles(ctx context.Context, instance string) ([]string, error) {
	var resp struct{ Metadata any `json:"metadata"` }
	if err := m.getJSON(ctx, "/1.0/instances/"+instance+"/logs/exec-output?project="+m.Project, &resp); err != nil { return nil, err }
	// Metadata may be []string or string-encoded JSON
	switch v := resp.Metadata.(type) {
	case []any:
		res := make([]string, 0, len(v))
		for _, it := range v { if s, ok := it.(string); ok { res = append(res, s) } }
		return res, nil
	case string:
		var arr []string
		_ = json.Unmarshal([]byte(v), &arr)
		return arr, nil
	default:
		return []string{}, nil
	}
}

// GetExecOutput fetches a specific exec-output file content.
func (m *ExecManager) GetExecOutput(ctx context.Context, instance, filename string) (string, error) {
	endpoint := "/1.0/instances/"+instance+"/logs/exec-output/"+filename+"?project="+m.Project
	resp, err := m.do(ctx, http.MethodGet, endpoint, nil, nil)
	if err != nil { return "", err }
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil { return "", err }
	return string(b), nil
}

func extractUUID(opURLorUUID string) string {
	p := opURLorUUID
	if i := strings.LastIndex(p, "/"); i >= 0 { p = p[i+1:] }
	return p
}

// WaitForExecOutputFiles polls until stdout/stderr files exist for the given operation.
func (m *ExecManager) WaitForExecOutputFiles(ctx context.Context, instance, opURLorUUID string, timeout, poll time.Duration) (stdoutFile, stderrFile string) {
	if timeout <= 0 { timeout = 10 * time.Second }
	if poll <= 0 { poll = 200 * time.Millisecond }
	want := extractUUID(opURLorUUID)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		files, _ := m.ListExecOutputFiles(ctx, instance)
		for _, f := range files {
			base := f
			if j := strings.LastIndex(base, "/"); j >= 0 { base = base[j+1:] }
			if base == "exec_"+want+".stdout" { stdoutFile = base }
			if base == "exec_"+want+".stderr" { stderrFile = base }
		}
		if stdoutFile != "" && stderrFile != "" { return }
		time.Sleep(poll)
	}
	return
}

// GetExecOutputs returns both texts for stdout and stderr if available.
func (m *ExecManager) GetExecOutputs(ctx context.Context, instance, opURLorUUID string, timeout time.Duration) (map[string]string, error) {
	out := map[string]string{}
	so, se := m.WaitForExecOutputFiles(ctx, instance, opURLorUUID, timeout, 200*time.Millisecond)
	if so != "" { txt, _ := m.GetExecOutput(ctx, instance, so); out["stdout"] = txt }
	if se != "" { txt, _ := m.GetExecOutput(ctx, instance, se); out["stderr"] = txt }
	return out, nil
}

// ExecWS executes a command via websockets and collects stdout/stderr until completion.
// Returns stdout, stderr, exit code, and operation URL.
func (m *ExecManager) ExecWS(ctx context.Context, instance string, command []string, interactive bool, env map[string]string, timeout time.Duration) (stdout, stderr string, exitCode *int, operation string, err error) {
	if timeout <= 0 { timeout = 30 * time.Second }
	payload := execRequest{Command: command, WaitForWebsocket: true, Interactive: interactive, Environment: env}
	var out opResp
	if err = m.postJSON(ctx, "/1.0/instances/"+instance+"/exec?project="+m.Project, payload, &out); err != nil { return }
	operation = out.Operation

	// Try read fds from operation metadata if not in initial resp
	fds := map[string]any{}
	// Fetch operation to get fds reliably
	var opMeta struct { Metadata any `json:"metadata"` }
	if e := m.getJSON(ctx, operation, &opMeta); e == nil {
		// metadata may contain fds at Metadata.fds or Metadata.metadata.fds
		m1 := AsMap(opMeta.Metadata)
		if v, ok := m1["fds"]; ok { fds = AsMap(v) } else if mm, ok := m1["metadata"]; ok {
			mm1 := AsMap(mm)
			if v2, ok2 := mm1["fds"]; ok2 { fds = AsMap(v2) }
		}
	}
	stdinSecret, _ := fds["0"].(string)
	ctrlSecret, _ := fds["control"].(string)
	outSecret, _ := fds["1"].(string)
	errSecret, _ := fds["2"].(string)
	if operation == "" || outSecret == "" || errSecret == "" {
		err = fmt.Errorf("missing websocket secrets in exec response: %v", fds)
		return
	}

	// Build websocket URLs
	wsStdout := m.wsURL(operation, outSecret)
	wsStderr := m.wsURL(operation, errSecret)
	wsControl := ""
	if ctrlSecret != "" { wsControl = m.wsURL(operation, ctrlSecret) }
	wsStdin := ""
	if stdinSecret != "" { wsStdin = m.wsURL(operation, stdinSecret) }

	stdout, stderr, exitCode, err = m.dialAndStream(ctx, wsStdout, wsStderr, wsControl, wsStdin, timeout)
	return
}

func (m *ExecManager) wsURL(restPath, secret string) string {
	// Convert base https:// to wss:// and append /websocket?secret=...
	base := *m.BaseURL
	scheme := "ws"
	if base.Scheme == "https" { scheme = "wss" }
	base.Scheme = scheme
	p := path.Join(base.Path, strings.TrimSuffix(restPath, "/"), "websocket")
	base.Path = p
	q := base.Query()
	q.Set("secret", secret)
	base.RawQuery = q.Encode()
	return base.String()
}

func (m *ExecManager) dialAndStream(ctx context.Context, wsStdout, wsStderr, wsControl, wsStdin string, timeout time.Duration) (string, string, *int, error) {
	dialer := websocket.Dialer{TLSClientConfig: cloneTLS(m.TLSConf), HandshakeTimeout: 15 * time.Second}
	// Channels for collecting output
	stdoutCh := make(chan []byte, 32)
	stderrCh := make(chan []byte, 32)
	errCh := make(chan error, 4)

	type closer interface{ Close() error }
	var cOut, cErr, cCtl, cIn closer

	dial := func(url string, onMsg func([]byte)) (closer, error) {
		if url == "" { return nil, nil }
		c, _, e := dialer.DialContext(ctx, url, nil)
		if e != nil { return nil, e }
		go func() {
			for {
				_, msg, e := c.ReadMessage()
				if e != nil { return }
				onMsg(msg)
			}
		}()
		return c, nil
	}

	var err error
	cOut, err = dial(wsStdout, func(b []byte){ stdoutCh <- append([]byte{}, b...) })
	if err != nil { return "", "", nil, err }
	cErr, err = dial(wsStderr, func(b []byte){ stderrCh <- append([]byte{}, b...) })
	if err != nil { if cOut!=nil{_ = cOut.Close()} ; return "", "", nil, err }
	if wsControl != "" {
		cCtl, err = dial(wsControl, func(_ []byte){})
		if err != nil { if cOut!=nil{_ = cOut.Close()}; if cErr!=nil{_ = cErr.Close()}; return "", "", nil, err }
		// send start on control
		_ = cCtl.(*websocket.Conn).WriteMessage(websocket.TextMessage, []byte(`{"command":"start"}`))
	}
	if wsStdin != "" {
		cIn, _ = dial(wsStdin, func(_ []byte){})
		if cIn != nil { _ = cIn.Close() }
	}

	// Wait for operation completion via /wait
	var exitCode *int
	done := make(chan struct{})
	go func(){
		defer close(done)
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			w, e := m.waitOnce(ctx, wsStdout) // we don't have op URL here; derive from ws path
			if e == nil && w != nil && w.Return != nil {
				exitCode = w.Return
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()

	// Collect output until done or timeout
	to := time.After(timeout)
	var sbOut, sbErr []byte
	for {
		select {
		case b := <-stdoutCh: sbOut = append(sbOut, b...)
		case b := <-stderrCh: sbErr = append(sbErr, b...)
		case e := <-errCh: if e != nil { return string(sbOut), string(sbErr), exitCode, e }
		case <-done:
			if cOut!=nil{_ = cOut.Close()}; if cErr!=nil{_ = cErr.Close()}; if cCtl!=nil{_ = cCtl.Close()}
			return string(sbOut), string(sbErr), exitCode, nil
		case <-to:
			if cOut!=nil{_ = cOut.Close()}; if cErr!=nil{_ = cErr.Close()}; if cCtl!=nil{_ = cCtl.Close()}
			return string(sbOut), string(sbErr), exitCode, fmt.Errorf("exec websocket timeout")
		}
	}
}

// waitOnce calls the operation wait endpoint with timeout=1 to check for a return code.
// We derive the operation URL from the websocket URL path: .../operations/<uuid>/websocket
func (m *ExecManager) waitOnce(ctx context.Context, wsURL string) (*struct{ Return *int `json:"return"` }, error) {
	u, err := url.Parse(wsURL)
	if err != nil { return nil, err }
	// remove trailing /websocket
	p := strings.TrimSuffix(u.Path, "/websocket")
	// convert back to REST base
	rest := *m.BaseURL
	rest.Path = path.Join(m.BaseURL.Path, p)
	endpoint := rest.Path + "/wait?timeout=1"
	var resp struct{
		Metadata any `json:"metadata"`
	}
	if err := m.getJSON(ctx, endpoint, &resp); err != nil { return nil, nil }
	m1 := AsMap(resp.Metadata)
	var ret *int
	if v, ok := m1["return"]; ok {
		if n, ok2 := v.(float64); ok2 { x := int(n); ret = &x }
	} else if mm, ok := m1["metadata"]; ok {
		mm1 := AsMap(mm)
		if v2, ok2 := mm1["return"]; ok2 {
			if n, ok3 := v2.(float64); ok3 { x := int(n); ret = &x }
		}
	}
	return &struct{ Return *int `json:"return"` }{Return: ret}, nil
}

func cloneTLS(in *tls.Config) *tls.Config {
	if in == nil { return &tls.Config{} }
	cp := *in
	return &cp
}
