// shotserver 仅供本地截图/调试：假阿里云数据挂到 127.0.0.1 并注入管理员头。
// 不进 FPK 包；正式二进制只走统一网关 Unix socket。
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/steven754/InkDNS/internal/alidns"
	"github.com/steven754/InkDNS/internal/store"
	"github.com/steven754/InkDNS/internal/web"
)

type fakeAPI struct{ records []alidns.Record }

func (f *fakeAPI) DescribeDomains() ([]alidns.Domain, error) {
	return []alidns.Domain{
		{DomainName: "example.cn", RecordCount: 12},
		{DomainName: "example.net", RecordCount: 28},
	}, nil
}
func (f *fakeAPI) DescribeDomainRecords(domain string) ([]alidns.Record, error) {
	return f.records, nil
}
func (f *fakeAPI) AddDomainRecord(domain, rr, typ, value string, ttl int, line string) (string, error) {
	return "new", nil
}
func (f *fakeAPI) UpdateDomainRecord(recordID, rr, typ, value string, ttl int, line string) error {
	return nil
}
func (f *fakeAPI) DeleteDomainRecord(recordID string) error { return nil }

func main() {
	addr := flag.String("addr", "127.0.0.1:18098", "listen address")
	data := flag.String("data", "", "data dir")
	noKey := flag.Bool("nokey", false, "simulate no AccessKey configured")
	flag.Parse()
	if *data == "" {
		dir, err := os.MkdirTemp("", "inkdns-shot")
		if err != nil {
			log.Fatal(err)
		}
		*data = dir
	}
	st := store.New(*data)
	if !*noKey {
		_ = st.SaveCredentials(store.Credentials{ID: "LTAI12345678903f8a", Secret: "demo"})
		st.AppendChange(store.Change{Actor: "admin（飞牛管理员）", Action: "passnat-update",
			Domain: "example.cn", Detail: "修正 nas.example.cn A 1.1.1.1 → 203.0.113.23（TTL 600）", OK: true})
	}
	fake := &fakeAPI{records: []alidns.Record{
		{RecordID: "r1", RR: "fn", Type: "A", Value: "203.0.113.23", TTL: 600, Line: "default", Status: "ENABLE"},
		{RecordID: "r2", RR: "fn-nas", Type: "A", Value: "203.0.113.23", TTL: 600, Line: "default", Status: "ENABLE"},
		{RecordID: "r3", RR: "www", Type: "A", Value: "203.0.113.23", TTL: 600, Line: "default", Status: "ENABLE"},
		{RecordID: "r4", RR: "@", Type: "MX", Value: "mx1.qiye.aliyun.com", TTL: 600, Line: "default", Status: "ENABLE"},
		{RecordID: "r5", RR: "@", Type: "TXT", Value: "v=spf1 include:spf.qiye.aliyun.com -all", TTL: 600, Line: "default", Status: "ENABLE"},
	}}
	h := web.New(st, "0.1.3")
	h.NewClient = func(id, secret string) alidns.API { return fake }
	mux := http.NewServeMux()
	h.Register(mux, "")
	inject := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Trim-Isadmin", "true")
		r.Header.Set("X-Trim-Username", "admin")
		mux.ServeHTTP(w, r)
	})
	fmt.Printf("shotserver on http://%s data=%s\n", *addr, *data)
	log.Fatal(http.ListenAndServe(*addr, web.RecoverMiddleware(web.GatewayMiddleware(inject))))
}
