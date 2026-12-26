package alidns

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPercentEncode(t *testing.T) {
	cases := map[string]string{
		"abcXYZ019-_.~": "abcXYZ019-_.~",
		"a b":           "a%20b",
		"a*b":           "a%2Ab",
		"a/b":           "a%2Fb",
		"a+b=c&d":       "a%2Bb%3Dc%26d",
		"中文":            "%E4%B8%AD%E6%96%87",
	}
	for in, want := range cases {
		if got := percentEncode(in); got != want {
			t.Errorf("percentEncode(%q)=%q want %q", in, got, want)
		}
	}
}

// 用阿里云文档的经典示例参数独立复算签名，验证排序/编码/HMAC 拼接无误。
func TestSign(t *testing.T) {
	params := map[string]string{
		"Action":           "DescribeDomainRecords",
		"DomainName":       "example.com",
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      "testid",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"SignatureNonce":   "abc123",
		"Timestamp":        "2026-12-26T14:00:00Z",
	}
	canonical := "AccessKeyId=testid&Action=DescribeDomainRecords&DomainName=example.com" +
		"&Format=JSON&SignatureMethod=HMAC-SHA1&SignatureNonce=abc123&SignatureVersion=1.0" +
		"&Timestamp=2026-12-26T14%3A00%3A00Z&Version=2015-01-09"
	stringToSign := "GET&%2F&" + percentEncode(canonical)
	mac := hmac.New(sha1.New, []byte("testsecret&"))
	mac.Write([]byte(stringToSign))
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if got := Sign(params, "testsecret"); got != want {
		t.Errorf("Sign=%q want %q", got, want)
	}
	// 参数顺序不应影响签名
	params2 := map[string]string{}
	for k, v := range params {
		params2[k] = v
	}
	if Sign(params2, "testsecret") != want {
		t.Error("签名不稳定")
	}
}

func TestClientAgainstMock(t *testing.T) {
	var actions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		actions = append(actions, q.Get("Action"))
		if q.Get("Signature") == "" || q.Get("AccessKeyId") != "id1" {
			t.Errorf("请求缺签名或 AccessKeyId: %s", r.URL.RawQuery)
		}
		// 服务端复算签名校验
		params := map[string]string{}
		for k := range q {
			if k != "Signature" {
				params[k] = q.Get(k)
			}
		}
		if Sign(params, "secret1") != q.Get("Signature") {
			t.Errorf("服务端复算签名不一致 action=%s", q.Get("Action"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch q.Get("Action") {
		case "DescribeDomains":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"TotalCount": 1,
				"Domains": map[string]interface{}{"Domain": []map[string]interface{}{
					{"DomainName": "example.cn", "RecordCount": 3}}},
			})
		case "DescribeDomainRecords":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"TotalCount": 1,
				"DomainRecords": map[string]interface{}{"Record": []map[string]interface{}{
					{"RecordId": "r1", "RR": "nas", "Type": "A", "Value": "1.2.3.4",
						"TTL": 600, "Line": "default", "Status": "ENABLE"}}},
			})
		case "AddDomainRecord":
			_ = json.NewEncoder(w).Encode(map[string]string{"RecordId": "r2"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{"RequestId": "x"})
		}
	}))
	defer srv.Close()

	c := New("id1", "secret1")
	c.Endpoint = srv.URL
	c.Now = func() time.Time { return time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC) }

	domains, err := c.DescribeDomains()
	if err != nil || len(domains) != 1 || domains[0].DomainName != "example.cn" {
		t.Fatalf("DescribeDomains=%v err=%v", domains, err)
	}
	records, err := c.DescribeDomainRecords("example.cn")
	if err != nil || len(records) != 1 || records[0].Value != "1.2.3.4" {
		t.Fatalf("DescribeDomainRecords=%v err=%v", records, err)
	}
	id, err := c.AddDomainRecord("example.cn", "nas", "A", "5.6.7.8", 600, "default")
	if err != nil || id != "r2" {
		t.Fatalf("Add=%q err=%v", id, err)
	}
	if err := c.UpdateDomainRecord("r1", "nas", "A", "5.6.7.8", 600, "default"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteDomainRecord("r1"); err != nil {
		t.Fatal(err)
	}
	want := "DescribeDomains,DescribeDomainRecords,AddDomainRecord,UpdateDomainRecord,DeleteDomainRecord"
	if strings.Join(actions, ",") != want {
		t.Errorf("actions=%v", actions)
	}
}

func TestClientError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Code": "Forbidden.RAM", "Message": "no permission"})
	}))
	defer srv.Close()
	c := New("id", "secret")
	c.Endpoint = srv.URL
	_, err := c.DescribeDomains()
	if err == nil || !strings.Contains(err.Error(), "Forbidden.RAM") {
		t.Fatalf("err=%v", err)
	}
}
