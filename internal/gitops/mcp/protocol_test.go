/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func modernBody(method string, extraParams string) string {
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"` + ProtocolVersion + `","io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`
	params := meta
	if extraParams != "" {
		params = extraParams + "," + meta
	}
	return `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{` + params + `}}`
}

type rpcReply struct {
	Result map[string]any `json:"result"`
	Error  *struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	} `json:"error"`
}

func doRPC(t *testing.T, h http.Handler, method, body string, headers map[string]string) (int, rpcReply) {
	t.Helper()
	req := httptest.NewRequest(method, "/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer valid-projected-token")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out rpcReply
	if rec.Body.Len() > 0 && strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v: %s", err, rec.Body.String())
		}
	}
	return rec.Code, out
}

func modernHeaders(method string) map[string]string {
	return map[string]string{"MCP-Protocol-Version": ProtocolVersion, "Mcp-Method": method}
}

func TestLegacyClientsRejected(t *testing.T) {
	bareDir, _ := setupGitOpsRepo(t)
	h, _ := newTestServer(t, bareDir)

	// initialize (handshake-based revisions) is answered with
	// UnsupportedProtocolVersion listing only ProtocolVersion.
	for _, requested := range []string{"2025-03-26", "2025-11-25"} {
		code, r := doRPC(t, h, http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+requested+`","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`, nil)
		if code != http.StatusBadRequest || r.Error == nil || r.Error.Code != errCodeUnsupportedProtocolVersion {
			t.Fatalf("initialize(%s): code=%d err=%+v", requested, code, r.Error)
		}
		if sv, _ := r.Error.Data["supported"].([]any); len(sv) != 1 || sv[0] != ProtocolVersion || r.Error.Data["requested"] != requested {
			t.Errorf("initialize(%s): bad error data %v", requested, r.Error.Data)
		}
	}

	// Requests without _meta are rejected, with or without a legacy header.
	for _, hv := range []string{"", "2025-11-25"} {
		hdr := map[string]string{"Mcp-Method": "tools/list"}
		if hv != "" {
			hdr["MCP-Protocol-Version"] = hv
		}
		if code, r := doRPC(t, h, http.MethodPost, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, hdr); code != http.StatusBadRequest || r.Error == nil {
			t.Errorf("legacy tools/list with header %q: code=%d %+v", hv, code, r)
		}
	}
}

func TestModernProtocol(t *testing.T) {
	bareDir, _ := setupGitOpsRepo(t)
	h, _ := newTestServer(t, bareDir)

	// server/discover
	code, r := doRPC(t, h, http.MethodPost, modernBody("server/discover", ""), modernHeaders("server/discover"))
	if code != http.StatusOK || r.Error != nil {
		t.Fatalf("server/discover: code=%d err=%+v", code, r.Error)
	}
	if r.Result["resultType"] != "complete" {
		t.Errorf("discover resultType = %v", r.Result["resultType"])
	}
	sv, _ := r.Result["supportedVersions"].([]any)
	if len(sv) != 1 || sv[0] != ProtocolVersion {
		t.Errorf("supportedVersions = %v", sv)
	}
	// Required by DiscoverResult (rmcp fails to parse the result without them).
	if ttl, ok := r.Result["ttlMs"].(float64); !ok || ttl != 0 {
		t.Errorf("discover ttlMs = %v, want 0", r.Result["ttlMs"])
	}
	if r.Result["cacheScope"] != "private" {
		t.Errorf("discover cacheScope = %v, want private", r.Result["cacheScope"])
	}
	meta, _ := r.Result["_meta"].(map[string]any)
	if si, _ := meta[metaServerInfo].(map[string]any); si["name"] != ServerName {
		t.Errorf("serverInfo missing from _meta: %v", r.Result["_meta"])
	}

	// tools/list
	code, r = doRPC(t, h, http.MethodPost, modernBody("tools/list", ""), modernHeaders("tools/list"))
	if code != http.StatusOK || r.Result["resultType"] != "complete" || r.Result["tools"] == nil {
		t.Fatalf("modern tools/list: code=%d %+v", code, r)
	}

	// tools/call with plain and base64-sentinel Mcp-Name.
	for _, name := range []string{ToolListOverlays, "=?base64?Z2l0b3BzX2xpc3Rfb3ZlcmxheXM=?="} {
		hdr := modernHeaders("tools/call")
		hdr["Mcp-Name"] = name
		code, r = doRPC(t, h, http.MethodPost, modernBody("tools/call", `"name":"`+ToolListOverlays+`","arguments":{}`), hdr)
		if code != http.StatusOK || r.Result["resultType"] != "complete" || r.Result["content"] == nil {
			t.Fatalf("modern tools/call (Mcp-Name %q): code=%d %+v", name, code, r)
		}
		if _, has := r.Result["structuredContent"]; has && r.Result["structuredContent"] == nil {
			t.Errorf("structuredContent should be omitted, not null")
		}
	}

	// Unknown method: 404 + -32601.
	code, r = doRPC(t, h, http.MethodPost, modernBody("nope/nope", ""), modernHeaders("nope/nope"))
	if code != http.StatusNotFound || r.Error == nil || r.Error.Code != -32601 {
		t.Fatalf("modern unknown method: code=%d %+v", code, r.Error)
	}
}

func TestModernProtocolValidation(t *testing.T) {
	bareDir, _ := setupGitOpsRepo(t)
	h, _ := newTestServer(t, bareDir)

	withoutHeader := func(k string) map[string]string {
		m := modernHeaders("tools/call")
		m["Mcp-Name"] = ToolListOverlays
		delete(m, k)
		return m
	}
	callBody := modernBody("tools/call", `"name":"`+ToolListOverlays+`","arguments":{}`)

	cases := []struct {
		name     string
		body     string
		headers  map[string]string
		wantCode int
	}{
		{"missing MCP-Protocol-Version", callBody, withoutHeader("MCP-Protocol-Version"), errCodeHeaderMismatch},
		{"missing Mcp-Method", callBody, withoutHeader("Mcp-Method"), errCodeHeaderMismatch},
		{"missing Mcp-Name", callBody, withoutHeader("Mcp-Name"), errCodeHeaderMismatch},
		{"Mcp-Name mismatch", callBody, func() map[string]string { m := withoutHeader(""); m["Mcp-Name"] = ToolCheckout; return m }(), errCodeHeaderMismatch},
		{"Mcp-Method mismatch", modernBody("tools/list", ""), modernHeaders("tools/call"), errCodeHeaderMismatch},
		{"version header/body mismatch", modernBody("tools/list", ""), map[string]string{"MCP-Protocol-Version": "2025-11-25", "Mcp-Method": "tools/list"}, errCodeHeaderMismatch},
		{"modern header, no _meta", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, modernHeaders("tools/list"), -32602},
		{"missing clientCapabilities", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + ProtocolVersion + `"}}}`, modernHeaders("tools/list"), -32602},
		{"unsupported future version", strings.ReplaceAll(modernBody("tools/list", ""), ProtocolVersion, "2099-01-01"), map[string]string{"MCP-Protocol-Version": "2099-01-01", "Mcp-Method": "tools/list"}, errCodeUnsupportedProtocolVersion},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, r := doRPC(t, h, http.MethodPost, tc.body, tc.headers)
			if code != http.StatusBadRequest || r.Error == nil || r.Error.Code != tc.wantCode {
				t.Fatalf("code=%d err=%+v, want 400/%d", code, r.Error, tc.wantCode)
			}
			if tc.wantCode == errCodeUnsupportedProtocolVersion {
				if r.Error.Data["requested"] != "2099-01-01" || r.Error.Data["supported"] == nil {
					t.Errorf("bad UnsupportedProtocolVersion data: %v", r.Error.Data)
				}
			}
		})
	}
}

func TestNonPostMethodsRejected(t *testing.T) {
	bareDir, _ := setupGitOpsRepo(t)
	h, _ := newTestServer(t, bareDir)
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		if code, _ := doRPC(t, h, m, "", nil); code != http.StatusMethodNotAllowed {
			t.Errorf("%s /mcp = %d, want 405", m, code)
		}
	}
}
