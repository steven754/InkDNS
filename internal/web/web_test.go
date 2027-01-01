package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/steven754/InkDNS/internal/alidns"
	"github.com/steven754/InkDNS/internal/store"
)

type fakeAPI struct {
	records []alidns.Record
	calls   []string
	nextID  int
}

func (f *fakeAPI) DescribeDomains() ([]alidns.Domain, error) {
	return []alidns.Domain{{DomainName: "example.cn", RecordCount: len(f.records)}}, nil
}
func (f *fakeAPI) DescribeDomainRecords(domain string) ([]alidns.Record, error) {
	return append([]alidns.Record{}, f.records...), nil
}
func (f *fakeAPI) AddDomainRecord(domain, rr, typ, value string, ttl int, line string) (string, error) {
	f.nextID++
	id := fmt.Sprintf("new%d", f.nextID)
	f.calls = append(f.calls, "add:"+rr+":"+typ+":"+value)
	f.records = append(f.records, alidns.Record{RecordID: id, RR: rr, Type: typ, Value: value, TTL: ttl, Line: line, Status: "ENABLE"})
	return id, nil
}
func (f *fakeAPI) UpdateDomainRecord(recordID, rr, typ, value string, ttl int, line string) error {
	f.calls = append(f.calls, "update:"+recordID+":"+value)
	for i := range f.records {
		if f.records[i].RecordID == recordID {
			f.records[i].RR, f.records[i].Type, f.records[i].Value, f.records[i].TTL = rr, typ, value, ttl
		}
	}
	return nil
}
func (f *fakeAPI) DeleteDomainRecord(recordID string) error {
	f.calls = append(f.calls, "delete:"+recordID)
	out := f.records[:0]
	for _, r := range f.records {
		if r.RecordID != recordID {
			out = append(out, r)
		}
	}
	f.records = out
	return nil
}

func setup(t *testing.T, fake alidns.API) http.Handler {
	t.Helper()
	st := store.New(t.TempDir())
	if err := st.SaveCredentials(store.Credentials{ID: "LTAI1234567890abcd", Secret: "s3cret"}); err != nil {
		t.Fatal(err)
	}
	h := New(st, "0.1.0")
	h.NewClient = func(id, secret string) alidns.API { return fake }
	mux := http.NewServeMux()
	h.Register(mux, "/app/inkdns")
	return RecoverMiddleware(GatewayMiddleware(mux))
}

func req(handler http.Handler, method, path string, body interface{}, headers map[string]string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, path, &buf)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	return rec
}

var admin = map[string]string{"X-Trim-Isadmin": "true", "X-Trim-Username": "admin"}

func TestAuth(t *testing.T) {
	h := setup(t, &fakeAPI{})
	if rec := req(h, "GET", "/app/inkdns/api/status", nil, admin); rec.Code != 200 {
		t.Fatalf("管理员应 200，得 %d", rec.Code)
	} else if strings.Contains(rec.Body.String(), "s3cret") {
		t.Fatal("状态接口泄露 Secret")
	}
	for name, hdrs := range map[string]map[string]string{
		"非管理员": {"X-Trim-Isadmin": "false"},
		"无头":   {},
	} {
		if rec := req(h, "GET", "/app/inkdns/api/status", nil, hdrs); rec.Code != 403 {
			t.Errorf("%s 应 403，得 %d", name, rec.Code)
		}
	}
	// 无网关标记时伪造管理员头也拒绝
	st := store.New(t.TempDir())
	h2 := New(st, "0.1.0")
	mux := http.NewServeMux()
	h2.Register(mux, "/app/inkdns")
	if rec := req(RecoverMiddleware(mux), "GET", "/app/inkdns/api/status", nil, admin); rec.Code != 403 {
		t.Errorf("无网关标记应 403，得 %d", rec.Code)
	}
}

func TestPassnatSyncFixAndConflict(t *testing.T) {
	fake := &fakeAPI{records: []alidns.Record{
		{RecordID: "r1", RR: "nas", Type: "A", Value: "1.1.1.1", TTL: 600, Status: "ENABLE"},
		{RecordID: "r2", RR: "nas", Type: "CNAME", Value: "old.example.com", TTL: 600, Status: "ENABLE"},
		{RecordID: "r3", RR: "nas", Type: "TXT", Value: "keepme", TTL: 600, Status: "ENABLE"},
		{RecordID: "r4", RR: "www", Type: "A", Value: "9.9.9.9", TTL: 600, Status: "ENABLE"},
	}}
	h := setup(t, fake)
	body := map[string]interface{}{"domain": "example.cn", "rr": "nas", "ip": "203.0.113.23", "ttl": 600}
	rec := req(h, "POST", "/app/inkdns/api/passnat/preview", body, admin)
	if rec.Code != 200 {
		t.Fatalf("preview %d %s", rec.Code, rec.Body)
	}
	var preview struct {
		Plan []planItem `json:"plan"`
		ID   string     `json:"planId"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &preview)
	kinds := map[string]int{}
	for _, p := range preview.Plan {
		kinds[p.Kind]++
	}
	if kinds["update"] != 1 || kinds["delete"] != 1 || kinds["warn"] != 1 {
		t.Fatalf("计划不对: %+v", preview.Plan)
	}
	body["planId"] = preview.ID
	rec = req(h, "POST", "/app/inkdns/api/passnat/execute", body, admin)
	if rec.Code != 200 {
		t.Fatalf("execute %d %s", rec.Code, rec.Body)
	}
	// 先确保目标 A 更新成功，再清理预览中的多余项
	if len(fake.calls) != 2 || fake.calls[1] != "delete:r2" || fake.calls[0] != "update:r1:203.0.113.23" {
		t.Fatalf("执行顺序不对: %v", fake.calls)
	}
	// TXT 和 www 没动
	if len(fake.records) != 3 {
		t.Fatalf("记录数应 3，得 %+v", fake.records)
	}
	// 再同步一次应是 keep
	rec = req(h, "POST", "/app/inkdns/api/passnat/preview", body, admin)
	_ = json.Unmarshal(rec.Body.Bytes(), &preview)
	foundKeep := false
	for _, p := range preview.Plan {
		if p.Kind == "keep" {
			foundKeep = true
		}
		if p.Kind == "add" || p.Kind == "update" || p.Kind == "delete" {
			t.Fatalf("已正确时不应再变更: %+v", preview.Plan)
		}
	}
	if !foundKeep {
		t.Fatal("应有 keep 项")
	}
}

func TestPassnatAddAndValidation(t *testing.T) {
	fake := &fakeAPI{}
	h := setup(t, fake)
	body := syncPreviewBody(t, h)
	rec := req(h, "POST", "/app/inkdns/api/passnat/execute", body, admin)
	if rec.Code != 200 || len(fake.records) != 1 || fake.records[0].Type != "A" {
		t.Fatalf("新增失败 %d %+v", rec.Code, fake.records)
	}
	rec = req(h, "POST", "/app/inkdns/api/passnat/preview",
		map[string]interface{}{"domain": "example.cn", "rr": "nas", "ip": "not-an-ip"}, admin)
	if rec.Code == 200 {
		t.Fatal("非法 IP 应拒绝")
	}
}

func TestRecordCRUDAndChanges(t *testing.T) {
	fake := &fakeAPI{}
	h := setup(t, fake)
	rec := req(h, "POST", "/app/inkdns/api/records", map[string]interface{}{
		"domain": "example.cn", "rr": "www", "type": "A", "value": "1.2.3.4", "ttl": 600}, admin)
	if rec.Code != 200 {
		t.Fatalf("add %d %s", rec.Code, rec.Body)
	}
	rec = req(h, "GET", "/app/inkdns/api/changes", nil, admin)
	if !strings.Contains(rec.Body.String(), "www.example.cn") {
		t.Fatalf("变更记录缺失: %s", rec.Body)
	}
}

func TestStoreEncryptionRoundTrip(t *testing.T) {
	st := store.New(t.TempDir())
	cred := store.Credentials{ID: "LTAI1234567890abcd", Secret: "topsecret"}
	if err := st.SaveCredentials(cred); err != nil {
		t.Fatal(err)
	}
	got, err := st.LoadCredentials()
	if err != nil || got != cred {
		t.Fatalf("round trip %+v err=%v", got, err)
	}
	if store.MaskID(cred.ID) != "LTAI••••••••abcd" {
		t.Fatalf("mask=%s", store.MaskID(cred.ID))
	}
}

func TestBatchDelete(t *testing.T) {
	fake := &fakeAPI{records: []alidns.Record{
		{RecordID: "r1", RR: "a", Type: "A", Value: "103.40.14.23", TTL: 600, Status: "ENABLE"},
		{RecordID: "r2", RR: "b", Type: "A", Value: "103.40.14.23", TTL: 600, Status: "ENABLE"},
		{RecordID: "r3", RR: "c", Type: "A", Value: "110.42.14.162", TTL: 600, Status: "ENABLE"},
	}}
	h := setup(t, fake)
	// r1/r2 正常删，ghost 不存在跳过，r1 重复只删一次
	rec := req(h, "POST", "/app/inkdns/api/records/batch-delete",
		map[string]interface{}{"domain": "example.cn", "recordIds": []string{"r1", "r2", "ghost", "r1"}}, admin)
	if rec.Code != 200 {
		t.Fatalf("批量删除应 200，得 %d %s", rec.Code, rec.Body.String())
	}
	if len(fake.records) != 1 || fake.records[0].RecordID != "r3" {
		t.Fatalf("应只剩 r3，得 %+v", fake.records)
	}
	var out struct {
		Results []struct {
			OK bool `json:"ok"`
		} `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Results) != 3 {
		t.Fatalf("结果应 3 条（去重）：%v %s", err, rec.Body.String())
	}
	if rec := req(h, "POST", "/app/inkdns/api/records/batch-delete",
		map[string]interface{}{"domain": "example.cn", "recordIds": []string{}}, admin); rec.Code != 400 {
		t.Fatalf("空清单应 400，得 %d", rec.Code)
	}
}
