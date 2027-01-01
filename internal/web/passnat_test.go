package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/steven754/InkDNS/internal/alidns"
)

const syncURL = "/app/inkdns/api/passnat/"

func syncPreviewBody(t *testing.T, h http.Handler) map[string]any {
	t.Helper()
	body := map[string]any{"domain": "example.cn", "rr": "nas", "ip": "203.0.113.23", "ttl": 600}
	rec := req(h, "POST", syncURL+"preview", body, admin)
	var plan syncPlan
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &plan) != nil || plan.ID == "" {
		t.Fatal(rec.Code, rec.Body)
	}
	body["planId"] = plan.ID
	return body
}

func syncRecord(id, typ, value string) alidns.Record {
	return alidns.Record{RecordID: id, RR: "nas", Type: typ, Value: value, Line: "default", TTL: 600, Status: "ENABLE"}
}

func TestExecutionRequiresUnchangedPreview(t *testing.T) {
	for _, change := range []string{"no preview", "domain", "rr", "ip", "ttl", "record added", "record disabled", "line changed", "value changed"} {
		t.Run(change, func(t *testing.T) {
			fake := &fakeAPI{records: []alidns.Record{syncRecord("a", "A", "192.0.2.10")}}
			h := setup(t, fake)
			body := syncPreviewBody(t, h)
			switch change {
			case "no preview":
				delete(body, "planId")
			case "domain":
				body["domain"] = "example.org"
			case "rr":
				body["rr"] = "other"
			case "ip":
				body["ip"] = "192.0.2.2"
			case "ttl":
				body["ttl"] = 3600
			case "record added":
				fake.records = append(fake.records, syncRecord("c", "CNAME", "old.example.cn"))
			case "record disabled":
				fake.records[0].Status = "DISABLE"
			case "line changed":
				fake.records[0].Line = "telecom"
			case "value changed":
				fake.records[0].Value = "192.0.2.9"
			}
			rec := req(h, "POST", syncURL+"execute", body, admin)
			if rec.Code != 409 || len(fake.calls) != 0 {
				t.Fatalf("stale preview accepted %d %+v", rec.Code, fake.calls)
			}
		})
	}
}

func TestDisabledAndOtherLinesAreNeverDeleted(t *testing.T) {
	off := syncRecord("off", "A", "203.0.113.23")
	off.Status = "DISABLE"
	other := syncRecord("other", "A", "192.0.2.1")
	other.Line = "telecom"
	active := syncRecord("current", "A", "203.0.113.23")
	active.TTL = 60
	fake := &fakeAPI{records: []alidns.Record{off, other, active}}
	h := setup(t, fake)
	body := syncPreviewBody(t, h)
	fake.records[0], fake.records[2] = fake.records[2], fake.records[0]
	rec := req(h, "POST", syncURL+"execute", body, admin)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), `"ok":false`) || strings.Join(fake.calls, ",") != "update:current:203.0.113.23" || fake.records[0].TTL != 600 || fake.records[1] != other || fake.records[2] != off {
		t.Fatal(rec.Body, fake.calls, fake.records)
	}
}

type failedDNS struct {
	*fakeAPI
	mode string
}

func (f *failedDNS) AddDomainRecord(domain, rr, typ, value string, ttl int, line string) (string, error) {
	f.calls = append(f.calls, "add")
	return "", errors.New("quota")
}
func (f *failedDNS) UpdateDomainRecord(id, rr, typ, value string, ttl int, line string) error {
	f.calls = append(f.calls, "update:"+id)
	if f.mode == "unconfirmed" {
		return nil
	}
	return errors.New("update failed")
}
func TestFailedTargetPreservesExistingRecords(t *testing.T) {
	for _, test := range []struct{ mode, typ, value, want string }{
		{"rejected", "CNAME", "old.example.cn", "update:old"},
		{"unconfirmed", "CNAME", "old.example.cn", "update:old"},
		{"quota", "AAAA", "2001:db8::1", "add"},
	} {
		t.Run(test.mode, func(t *testing.T) {
			before := []alidns.Record{syncRecord("old", test.typ, test.value)}
			fake := &failedDNS{fakeAPI: &fakeAPI{records: append([]alidns.Record{}, before...)}, mode: test.mode}
			h := setup(t, fake)
			body := syncPreviewBody(t, h)
			rec := req(h, "POST", syncURL+"execute", body, admin)
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":false`) || strings.Join(fake.calls, ",") != test.want || !reflect.DeepEqual(before, fake.records) {
				t.Fatal(rec.Body, fake.calls, fake.records)
			}
		})
	}
}

func TestConvertCNAMEInPlace(t *testing.T) {
	fake := &fakeAPI{records: []alidns.Record{syncRecord("old", "CNAME", "old.example.cn")}}
	h := setup(t, fake)
	rec := req(h, "POST", syncURL+"execute", syncPreviewBody(t, h), admin)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), `"ok":false`) || strings.Join(fake.calls, ",") != "update:old:203.0.113.23" || len(fake.records) != 1 || fake.records[0].Type != "A" {
		t.Fatal(rec.Body, fake.calls)
	}
}

func TestCleanupChecksBothOldAndNewRecords(t *testing.T) {
	active := syncRecord("active", "A", "203.0.113.23")
	old := syncRecord("old", "A", "192.0.2.10")
	body := passnatRequest{Domain: "example.cn", RR: "nas", IP: active.Value, TTL: 600}
	fake := &fakeAPI{records: []alidns.Record{active, old}}
	if err := verifySync(fake, body, "active", &old); err != nil {
		t.Fatal(err)
	}
	fake.records[1].Value = "192.0.2.20"
	if verifySync(fake, body, "active", &old) == nil {
		t.Fatal("changed deletion candidate accepted")
	}
	fake.records[1] = old
	fake.records[0].Status = "DISABLE"
	if verifySync(fake, body, "active", &old) == nil {
		t.Fatal("disabled target accepted")
	}
}
