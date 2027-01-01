// Package alidns 是阿里云云解析（Alibaba Cloud DNS）RPC API 的最小客户端。
// 端点 alidns.aliyuncs.com，版本 2015-01-09，HMAC-SHA1 签名，零依赖。
package alidns

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultEndpoint = "https://alidns.aliyuncs.com"
	APIVersion      = "2015-01-09"
)

type Domain struct {
	DomainName  string `json:"domainName"`
	RecordCount int    `json:"recordCount"`
}

type Record struct {
	RecordID string `json:"recordId"`
	RR       string `json:"rr"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl"`
	Line     string `json:"line"`
	Status   string `json:"status"`
	Priority int    `json:"priority,omitempty"`
}

// API 是 Web 层依赖的接口，测试/截图可注入假实现。
type API interface {
	DescribeDomains() ([]Domain, error)
	DescribeDomainRecords(domain string) ([]Record, error)
	AddDomainRecord(domain, rr, typ, value string, ttl int, line string) (string, error)
	UpdateDomainRecord(recordID, rr, typ, value string, ttl int, line string) error
	DeleteDomainRecord(recordID string) error
}

type Client struct {
	AccessKeyID     string
	AccessKeySecret string
	Endpoint        string
	HTTP            *http.Client
	Now             func() time.Time
}

func New(id, secret string) *Client {
	return &Client{AccessKeyID: id, AccessKeySecret: secret, Endpoint: DefaultEndpoint,
		HTTP: &http.Client{Timeout: 20 * time.Second}, Now: time.Now}
}

// percentEncode 按阿里云 RFC3986 规则编码：A-Za-z0-9-_.~ 不编码，
// 空格 %20，* %2A，~ 保持原样。
func percentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// Sign 计算 RPC 签名：参数排序后拼 canonicalQueryString，
// stringToSign = "GET&%2F&" + percentEncode(canonical)，
// HMAC-SHA1(key=secret+"&") 后 Base64。
func Sign(params map[string]string, secret string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, percentEncode(k)+"="+percentEncode(params[k]))
	}
	canonical := strings.Join(parts, "&")
	stringToSign := "GET&" + percentEncode("/") + "&" + percentEncode(canonical)
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func nonce() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return hex.EncodeToString(buf)
}

type apiError struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

func (c *Client) call(action string, extra map[string]string) (json.RawMessage, error) {
	params := map[string]string{
		"Action":           action,
		"Format":           "JSON",
		"Version":          APIVersion,
		"AccessKeyId":      c.AccessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"SignatureNonce":   nonce(),
		"Timestamp":        c.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	for k, v := range extra {
		params[k] = v
	}
	params["Signature"] = Sign(params, c.AccessKeySecret)
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	resp, err := c.HTTP.Get(endpoint + "/?" + q.Encode())
	if err != nil {
		return nil, fmt.Errorf("请求阿里云失败：%w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var e apiError
	_ = json.Unmarshal(body, &e)
	if resp.StatusCode != http.StatusOK || e.Code != "" {
		if e.Code != "" {
			return nil, fmt.Errorf("阿里云返回 %s：%s", e.Code, e.Message)
		}
		return nil, fmt.Errorf("阿里云 HTTP %d：%s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func (c *Client) DescribeDomains() ([]Domain, error) {
	var domains []Domain
	for page := 1; ; page++ {
		raw, err := c.call("DescribeDomains", map[string]string{
			"PageNumber": strconv.Itoa(page), "PageSize": "100",
		})
		if err != nil {
			return nil, err
		}
		var out struct {
			TotalCount int `json:"TotalCount"`
			Domains    struct {
				Domain []struct {
					DomainName  string `json:"DomainName"`
					RecordCount int    `json:"RecordCount"`
				} `json:"Domain"`
			} `json:"Domains"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		for _, d := range out.Domains.Domain {
			domains = append(domains, Domain{DomainName: d.DomainName, RecordCount: d.RecordCount})
		}
		if len(domains) >= out.TotalCount || len(out.Domains.Domain) == 0 {
			break
		}
	}
	if domains == nil {
		domains = []Domain{}
	}
	return domains, nil
}

func (c *Client) DescribeDomainRecords(domain string) ([]Record, error) {
	var records []Record
	for page := 1; ; page++ {
		raw, err := c.call("DescribeDomainRecords", map[string]string{
			"DomainName": domain, "PageNumber": strconv.Itoa(page), "PageSize": "500",
		})
		if err != nil {
			return nil, err
		}
		var out struct {
			TotalCount    int `json:"TotalCount"`
			DomainRecords struct {
				Record []struct {
					RecordID string `json:"RecordId"`
					RR       string `json:"RR"`
					Type     string `json:"Type"`
					Value    string `json:"Value"`
					TTL      int    `json:"TTL"`
					Line     string `json:"Line"`
					Status   string `json:"Status"`
					Priority int    `json:"Priority"`
				} `json:"Record"`
			} `json:"DomainRecords"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		for _, r := range out.DomainRecords.Record {
			records = append(records, Record{RecordID: r.RecordID, RR: r.RR, Type: r.Type,
				Value: r.Value, TTL: r.TTL, Line: r.Line, Status: r.Status, Priority: r.Priority})
		}
		if len(records) >= out.TotalCount || len(out.DomainRecords.Record) == 0 {
			break
		}
	}
	if records == nil {
		records = []Record{}
	}
	return records, nil
}

func (c *Client) AddDomainRecord(domain, rr, typ, value string, ttl int, line string) (string, error) {
	if line == "" {
		line = "default"
	}
	raw, err := c.call("AddDomainRecord", map[string]string{
		"DomainName": domain, "RR": rr, "Type": typ, "Value": value,
		"TTL": strconv.Itoa(ttl), "Line": line,
	})
	if err != nil {
		return "", err
	}
	var out struct {
		RecordID string `json:"RecordId"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.RecordID, nil
}

func (c *Client) UpdateDomainRecord(recordID, rr, typ, value string, ttl int, line string) error {
	if line == "" {
		line = "default"
	}
	_, err := c.call("UpdateDomainRecord", map[string]string{
		"RecordId": recordID, "RR": rr, "Type": typ, "Value": value,
		"TTL": strconv.Itoa(ttl), "Line": line,
	})
	return err
}

func (c *Client) DeleteDomainRecord(recordID string) error {
	_, err := c.call("DeleteDomainRecord", map[string]string{"RecordId": recordID})
	return err
}
