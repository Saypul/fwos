package web

import (
	"net/http"
	"strings"
	"testing"

	"fwos/internal/users"
)

func TestAPI(t *testing.T) {
	ts, _, a := newTestServer(t)
	st := users.New(a.StateDir())
	st.List()
	op, _ := st.CreateToken("ansible", users.Operator, nil, 0)
	ro, _ := st.CreateToken("grafana", users.Viewer, nil, 0)
	do := func(method, path, tok, body string) (int, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b := new(strings.Builder)
		buf := make([]byte, 1<<16)
		for {
			n, err := resp.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		return resp.StatusCode, b.String()
	}
	if code, _ := do("GET", "/api/v1/status", "", ""); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if code, body := do("GET", "/api/v1/status", ro, ""); code != 200 || !strings.Contains(body, `"hostname":"bentara"`) {
		t.Errorf("status: %d %s", code, body)
	}
	if code, _ := do("POST", "/api/v1/rules", ro, `{"chain":"input","action":"accept"}`); code != 403 {
		t.Errorf("viewer write: %d", code)
	}
	code, body := do("POST", "/api/v1/rules?position=top", op, `{"chain":"input","proto":"tcp","ports":["2222"],"action":"accept","comment":"dari api"}`)
	if code != 201 || !strings.Contains(body, `"comment":"dari api"`) {
		t.Fatalf("add rule: %d %s", code, body)
	}
	if code, body := do("POST", "/api/v1/rules", op, `{"chain":"bogus","action":"accept"}`); code != 422 || !strings.Contains(body, "chain must be") {
		t.Errorf("invalid rule: %d %s", code, body)
	}
	if code, body := do("GET", "/api/v1/diff", op, ""); code != 200 || !strings.Contains(body, "dari api") {
		t.Errorf("diff: %s", body)
	}
	if code, body := do("POST", "/api/v1/apply", op, `{"confirm":0}`); code != 200 || !strings.Contains(body, `"pending":false`) {
		t.Fatalf("apply: %d %s", code, body)
	}
	if vs := a.Versions(); !strings.HasPrefix(vs[0].Note, "api:ansible@") {
		t.Errorf("history note: %+v", vs[0])
	}
	if code, body := do("GET", "/api/v1/config?source=running&format=json", ro, ""); code != 200 || !strings.Contains(body, `"comment":"dari api"`) {
		t.Errorf("config json: %d", code)
	}
	if code, body := do("PUT", "/api/v1/objects/kantor", op, `{"addresses":["10.50.0.0/16"],"comment":"cabang"}`); code != 200 || !strings.Contains(body, "10.50.0.0/16") {
		t.Errorf("object: %d %s", code, body)
	}
	if code, _ := do("GET", "/api/v1/status", "bnt_salah", ""); code != 401 {
		t.Errorf("bad token: %d", code)
	}
}
