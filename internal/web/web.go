// Package web 提供墨析的网关 Web 界面与 API。
// 安全：仅飞牛统一网关管理员（X-Trim-Isadmin）可进，无应用账号/密码；
// AccessKey 加密保存在 NAS 本地，界面只显示掩码，日志不打 Secret。
package web

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/steven754/InkDNS/internal/alidns"
	"github.com/steven754/InkDNS/internal/store"
)

//go:embed index.html
var indexHTML []byte

//go:embed icon.png
var iconPNG []byte

type Handler struct {
	Store   *store.Store
	Version string
	// NewClient 可注入假实现（测试/截图）；nil 时用真实阿里云客户端。
	NewClient func(id, secret string) alidns.API
}

func New(st *store.Store, version string) *Handler {
	return &Handler{Store: st, Version: version}
}

func (h *Handler) client() (alidns.API, store.Credentials, error) {
	cred, err := h.Store.LoadCredentials()
	if err != nil {
		return nil, cred, err
	}
	if h.NewClient != nil {
		return h.NewClient(cred.ID, cred.Secret), cred, nil
	}
	return alidns.New(cred.ID, cred.Secret), cred, nil
}

type gatewayKey struct{}
type baseKey struct{}
type actorKey struct{}

func RecoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("警告：请求 %s %s panic 已恢复：%v", r.Method, r.URL.Path, rec)
				http.Error(w, "墨析内部错误（已记录日志，进程未退出），请刷新重试", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// GatewayMiddleware 标记请求来自飞牛统一网关 Unix socket 入口。
// 身份头只在这个入口可信；没有这个标记的请求一律拒绝。
func GatewayMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), gatewayKey{}, true)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isGateway(r *http.Request) bool { return r.Context().Value(gatewayKey{}) == true }

func baseOf(r *http.Request) string {
	if v, ok := r.Context().Value(baseKey{}).(string); ok {
		return v
	}
	return ""
}

func actorOf(r *http.Request) string {
	if v, ok := r.Context().Value(actorKey{}).(string); ok {
		return v
	}
	return "unknown"
}

func (h *Handler) actor(r *http.Request) (string, bool) {
	if isGateway(r) {
		isAdmin := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Trim-Isadmin")))
		if isAdmin == "true" || isAdmin == "1" {
			name := r.Header.Get("X-Trim-Username")
			if name == "" {
				return "飞牛管理员", true
			}
			return name + "（飞牛管理员）", true
		}
		log.Printf("网关请求被拒：X-Trim-Isadmin=%q path=%s", isAdmin, r.URL.Path)
		return "", false
	}
	return "", false
}

func (h *Handler) auth(fn http.HandlerFunc, base string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := h.actor(r)
		if !ok {
			http.Error(w, "墨析仅限飞牛管理员账号使用：它持有阿里云 AccessKey 并能改解析记录，普通用户不能进入。请用管理员账号登录飞牛后重试。", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), baseKey{}, base)
		ctx = context.WithValue(ctx, actorKey{}, actor)
		fn(w, r.WithContext(ctx))
	}
}

func (h *Handler) Register(mux *http.ServeMux, prefix string) {
	base := strings.TrimSuffix(prefix, "/")
	reg := func(pattern string, fn http.HandlerFunc) {
		mux.HandleFunc(base+pattern, h.auth(fn, base))
	}
	reg("/", h.index)
	reg("/icon.png", h.icon)
	reg("/api/status", h.apiStatus)
	reg("/api/credentials", h.apiCredentials)
	reg("/api/domains", h.apiDomains)
	reg("/api/records", h.apiRecords)
	reg("/api/records/batch-delete", h.apiBatchDelete)
	reg("/api/passnat/preview", h.apiPassnatPreview)
	reg("/api/passnat/execute", h.apiPassnatExecute)
	reg("/api/changes", h.apiChanges)
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	status := http.StatusBadGateway
	if errors.Is(err, store.ErrNoCredentials) {
		status = http.StatusPreconditionFailed
	}
	http.Error(w, err.Error(), status)
}

func (h *Handler) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != baseOf(r)+"/" && r.URL.Path != baseOf(r) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

func (h *Handler) icon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(iconPNG)
}

func (h *Handler) apiStatus(w http.ResponseWriter, r *http.Request) {
	cred, err := h.Store.LoadCredentials()
	hasKey := err == nil
	masked := ""
	if hasKey {
		masked = store.MaskID(cred.ID)
	}
	writeJSON(w, map[string]interface{}{
		"version": h.Version, "actor": actorOf(r),
		"hasKey": hasKey, "maskedId": masked,
	})
}

type credentialsRequest struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

func (h *Handler) apiCredentials(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var req credentialsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "请求格式错误", http.StatusBadRequest)
			return
		}
		req.ID = strings.TrimSpace(req.ID)
		req.Secret = strings.TrimSpace(req.Secret)
		if req.ID == "" || req.Secret == "" {
			http.Error(w, "AccessKey ID 和 Secret 都要填", http.StatusBadRequest)
			return
		}
		// 保存前先验证能调通云解析，避免存错了还以为配好了。
		var api alidns.API
		if h.NewClient != nil {
			api = h.NewClient(req.ID, req.Secret)
		} else {
			api = alidns.New(req.ID, req.Secret)
		}
		domains, err := api.DescribeDomains()
		if err != nil {
			http.Error(w, "验证失败，未保存："+err.Error(), http.StatusBadRequest)
			return
		}
		if err := h.Store.SaveCredentials(store.Credentials{ID: req.ID, Secret: req.Secret}); err != nil {
			http.Error(w, "保存失败："+err.Error(), http.StatusInternalServerError)
			return
		}
		log.Printf("AccessKey 已更新：actor=%s id=%s 域名数=%d", actorOf(r), store.MaskID(req.ID), len(domains))
		h.Store.AppendChange(store.Change{Actor: actorOf(r), Action: "credentials",
			Detail: "更新 AccessKey " + store.MaskID(req.ID), OK: true})
		writeJSON(w, map[string]interface{}{"ok": true, "maskedId": store.MaskID(req.ID), "domains": domains})
	case http.MethodDelete:
		if err := h.Store.ClearCredentials(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		h.Store.AppendChange(store.Change{Actor: actorOf(r), Action: "credentials",
			Detail: "清除 AccessKey", OK: true})
		writeJSON(w, map[string]bool{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) apiDomains(w http.ResponseWriter, r *http.Request) {
	api, _, err := h.client()
	if err != nil {
		writeErr(w, err)
		return
	}
	domains, err := api.DescribeDomains()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, domains)
}

type recordRequest struct {
	Domain   string `json:"domain"`
	RecordID string `json:"recordId"`
	RR       string `json:"rr"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl"`
	Line     string `json:"line"`
}

var rrPattern = regexp.MustCompile(`^(@|\*|[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*)$`)

func validateRecord(req recordRequest) error {
	if req.Domain == "" {
		return errors.New("域名不能为空")
	}
	if !rrPattern.MatchString(req.RR) {
		return errors.New("主机记录格式不对（填子域名部分，如 nas，根域名填 @）")
	}
	if req.Type == "" || req.Value == "" {
		return errors.New("类型和记录值不能为空")
	}
	if req.TTL < 60 || req.TTL > 86400 {
		return errors.New("TTL 需在 60–86400 秒之间")
	}
	if req.Type == "A" {
		ip := net.ParseIP(req.Value)
		if ip == nil || ip.To4() == nil {
			return errors.New("A 记录值必须是 IPv4 地址")
		}
	}
	return nil
}

func (h *Handler) apiRecords(w http.ResponseWriter, r *http.Request) {
	api, _, err := h.client()
	if err != nil {
		writeErr(w, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		domain := r.URL.Query().Get("domain")
		if domain == "" {
			http.Error(w, "缺少 domain 参数", http.StatusBadRequest)
			return
		}
		records, err := api.DescribeDomainRecords(domain)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, records)
	case http.MethodPost, http.MethodPut:
		var req recordRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "请求格式错误", http.StatusBadRequest)
			return
		}
		if req.TTL == 0 {
			req.TTL = 600
		}
		if err := validateRecord(req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		detail := fmt.Sprintf("%s.%s %s → %s（TTL %d）", req.RR, req.Domain, req.Type, req.Value, req.TTL)
		var opErr error
		action := "add"
		if r.Method == http.MethodPost {
			_, opErr = api.AddDomainRecord(req.Domain, req.RR, req.Type, req.Value, req.TTL, req.Line)
		} else {
			action = "update"
			if req.RecordID == "" {
				http.Error(w, "修改记录缺少 recordId", http.StatusBadRequest)
				return
			}
			opErr = api.UpdateDomainRecord(req.RecordID, req.RR, req.Type, req.Value, req.TTL, req.Line)
		}
		h.Store.AppendChange(store.Change{Actor: actorOf(r), Action: action, Domain: req.Domain,
			Detail: detail, OK: opErr == nil, Error: errText(opErr)})
		if opErr != nil {
			writeErr(w, opErr)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	case http.MethodDelete:
		q := r.URL.Query()
		recordID, domain := q.Get("recordId"), q.Get("domain")
		if recordID == "" {
			http.Error(w, "缺少 recordId 参数", http.StatusBadRequest)
			return
		}
		detail := fmt.Sprintf("%s.%s %s → %s", q.Get("rr"), domain, q.Get("type"), q.Get("value"))
		opErr := api.DeleteDomainRecord(recordID)
		h.Store.AppendChange(store.Change{Actor: actorOf(r), Action: "delete", Domain: domain,
			Detail: detail, OK: opErr == nil, Error: errText(opErr)})
		if opErr != nil {
			writeErr(w, opErr)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// apiBatchDelete 批量删除：执行前重新拉取该域名记录，只删仍存在且属于该域名的
// recordId，逐条删除并写变更记录，部分失败不中断其余，返回逐条结果。
func (h *Handler) apiBatchDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Domain    string   `json:"domain"`
		RecordIDs []string `json:"recordIds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Domain == "" || len(req.RecordIDs) == 0 {
		http.Error(w, "缺少 domain 或 recordIds", http.StatusBadRequest)
		return
	}
	if len(req.RecordIDs) > 500 {
		http.Error(w, "单次批量删除最多 500 条", http.StatusBadRequest)
		return
	}
	api, _, err := h.client()
	if err != nil {
		writeErr(w, err)
		return
	}
	current, err := api.DescribeDomainRecords(req.Domain)
	if err != nil {
		writeErr(w, err)
		return
	}
	byID := map[string]alidns.Record{}
	for _, rec := range current {
		byID[rec.RecordID] = rec
	}
	type result struct {
		RecordID string `json:"recordId"`
		Text     string `json:"text"`
		OK       bool   `json:"ok"`
		Error    string `json:"error,omitempty"`
	}
	results := []result{}
	seen := map[string]bool{}
	for _, id := range req.RecordIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		rec, ok := byID[id]
		if !ok {
			results = append(results, result{RecordID: id, Text: id, OK: false, Error: "记录已不存在或不属于该域名，跳过"})
			continue
		}
		detail := fmt.Sprintf("%s.%s %s → %s", rec.RR, req.Domain, rec.Type, rec.Value)
		opErr := api.DeleteDomainRecord(id)
		h.Store.AppendChange(store.Change{Actor: actorOf(r), Action: "batch-delete", Domain: req.Domain,
			Detail: detail, OK: opErr == nil, Error: errText(opErr)})
		results = append(results, result{RecordID: id, Text: detail, OK: opErr == nil, Error: errText(opErr)})
	}
	writeJSON(w, map[string]interface{}{"results": results})
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ---- 一键同步（A 记录指向目标 IP，如 PassNAT 穿透节点） ----

type passnatRequest struct {
	Domain string `json:"domain"`
	RR     string `json:"rr"`
	IP     string `json:"ip"`
	TTL    int    `json:"ttl"`
}

type planItem struct {
	Kind     string `json:"kind"` // add/update/delete/keep/warn
	RecordID string `json:"recordId,omitempty"`
	Text     string `json:"text"`
}

// planPassnat 对比现有记录生成变更计划：
// 已有正确 A 记录→keep；A 值不对→update 第一条、delete 多余 A；
// CNAME/AAAA 与 A 冲突→delete；其他类型（TXT/MX 等）不碰只 warn；
// 没有任何同名记录→add。
func planPassnat(records []alidns.Record, req passnatRequest) []planItem {
	var plan []planItem
	var aRecords []alidns.Record
	for _, rec := range records {
		if !strings.EqualFold(rec.RR, req.RR) {
			continue
		}
		switch strings.ToUpper(rec.Type) {
		case "A":
			aRecords = append(aRecords, rec)
		case "CNAME", "AAAA":
			plan = append(plan, planItem{Kind: "delete", RecordID: rec.RecordID,
				Text: fmt.Sprintf("删除冲突 %s.%s %s → %s（与 A 记录冲突）", req.RR, req.Domain, rec.Type, rec.Value)})
		default:
			plan = append(plan, planItem{Kind: "warn", RecordID: rec.RecordID,
				Text: fmt.Sprintf("保留 %s.%s %s → %s（不冲突，不动）", req.RR, req.Domain, rec.Type, rec.Value)})
		}
	}
	if len(aRecords) == 0 {
		plan = append([]planItem{{Kind: "add",
			Text: fmt.Sprintf("新增 %s.%s A → %s（TTL %d）", req.RR, req.Domain, req.IP, req.TTL)}}, plan...)
		return plan
	}
	first := aRecords[0]
	if first.Value == req.IP {
		plan = append([]planItem{{Kind: "keep", RecordID: first.RecordID,
			Text: fmt.Sprintf("已正确 %s.%s A → %s，无需修改", req.RR, req.Domain, req.IP)}}, plan...)
	} else {
		plan = append([]planItem{{Kind: "update", RecordID: first.RecordID,
			Text: fmt.Sprintf("修正 %s.%s A %s → %s（TTL %d）", req.RR, req.Domain, first.Value, req.IP, req.TTL)}}, plan...)
	}
	for _, extra := range aRecords[1:] {
		plan = append(plan, planItem{Kind: "delete", RecordID: extra.RecordID,
			Text: fmt.Sprintf("删除多余 %s.%s A → %s（只保留一条指向目标 IP）", req.RR, req.Domain, extra.Value)})
	}
	return plan
}

func (h *Handler) passnatPlan(r *http.Request) (alidns.API, passnatRequest, []planItem, error) {
	var req passnatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return nil, req, nil, errors.New("请求格式错误")
	}
	req.RR = strings.TrimSpace(req.RR)
	req.IP = strings.TrimSpace(req.IP)
	if req.TTL == 0 {
		req.TTL = 600
	}
	if req.Domain == "" || !rrPattern.MatchString(req.RR) {
		return nil, req, nil, errors.New("域名或子域名格式不对")
	}
	ip := net.ParseIP(req.IP)
	if ip == nil || ip.To4() == nil {
		return nil, req, nil, errors.New("目标必须是 IPv4 地址")
	}
	if req.TTL < 60 || req.TTL > 86400 {
		return nil, req, nil, errors.New("TTL 需在 60–86400 秒之间")
	}
	api, _, err := h.client()
	if err != nil {
		return nil, req, nil, err
	}
	records, err := api.DescribeDomainRecords(req.Domain)
	if err != nil {
		return nil, req, nil, err
	}
	return api, req, planPassnat(records, req), nil
}

func (h *Handler) apiPassnatPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	_, req, plan, err := h.passnatPlan(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, map[string]interface{}{"request": req, "plan": plan})
}

func (h *Handler) apiPassnatExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// 执行时重新拉取记录重新算计划，避免预览后记录已被别人改动。
	api, req, plan, err := h.passnatPlan(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	type result struct {
		planItem
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	results := []result{}
	// 先删冲突（CNAME 在时加 A 会被阿里云拒绝），再新增/修正。
	ordered := append([]planItem{}, plan...)
	sortPlan(ordered)
	for _, item := range ordered {
		if item.Kind == "keep" || item.Kind == "warn" {
			results = append(results, result{planItem: item, OK: true})
			continue
		}
		var opErr error
		switch item.Kind {
		case "delete":
			opErr = api.DeleteDomainRecord(item.RecordID)
		case "add":
			_, opErr = api.AddDomainRecord(req.Domain, req.RR, "A", req.IP, req.TTL, "default")
		case "update":
			opErr = api.UpdateDomainRecord(item.RecordID, req.RR, "A", req.IP, req.TTL, "default")
		}
		h.Store.AppendChange(store.Change{Actor: actorOf(r), Action: "passnat-" + item.Kind,
			Domain: req.Domain, Detail: item.Text, OK: opErr == nil, Error: errText(opErr)})
		results = append(results, result{planItem: item, OK: opErr == nil, Error: errText(opErr)})
		if opErr != nil {
			break
		}
	}
	writeJSON(w, map[string]interface{}{"request": req, "results": results})
}

func sortPlan(plan []planItem) {
	rank := map[string]int{"delete": 0, "add": 1, "update": 1, "keep": 2, "warn": 2}
	for i := 1; i < len(plan); i++ {
		for j := i; j > 0 && rank[plan[j].Kind] < rank[plan[j-1].Kind]; j-- {
			plan[j], plan[j-1] = plan[j-1], plan[j]
		}
	}
}

func (h *Handler) apiChanges(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, h.Store.Changes())
}
