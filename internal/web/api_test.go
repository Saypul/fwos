package web

import (
	"net/http"
	"net/url"
	"regexp"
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

func TestAPITokensPanel(t *testing.T) {
	ts, cl, _ := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	page = body(t)(cl.PostForm(ts.URL+"/users/tokens/add", url.Values{"csrf": {csrf}, "name": {"terraform"}, "role": {"operator"}, "days": {"30"}}))
	m := regexp.MustCompile(`bnt_[0-9a-f]{64}`).FindString(page)
	if m == "" {
		t.Fatalf("token not shown:\n%s", page)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/rules", nil)
	req.Header.Set("Authorization", "Bearer "+m)
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("token from panel: %v %v", err, resp.StatusCode)
	}
	if page := body(t)(cl.Get(ts.URL + "/users")); strings.Contains(page, m) || !strings.Contains(page, "terraform") {
		t.Error("token shown again, or not listed")
	}
	if resp, _ := ts.Client().Get(ts.URL + "/api/v1/openapi.json"); resp.StatusCode != 200 {
		t.Errorf("openapi: %d", resp.StatusCode)
	}
	body(t)(cl.PostForm(ts.URL+"/users/tokens/terraform/delete", url.Values{"csrf": {csrf}}))
	resp, _ = ts.Client().Do(req)
	if resp.StatusCode != 401 {
		t.Error("revoked token still works")
	}
}
