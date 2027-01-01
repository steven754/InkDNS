package web

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"

	"github.com/steven754/InkDNS/internal/alidns"
	"github.com/steven754/InkDNS/internal/store"
)

type passnatRequest struct {
	Domain string `json:"domain"`
	RR     string `json:"rr"`
	IP     string `json:"ip"`
	TTL    int    `json:"ttl"`
}

type planItem struct {
	Kind     string `json:"kind"`
	RecordID string `json:"recordId,omitempty"`
	Text     string `json:"text"`
	before   alidns.Record
}

type syncPlan struct {
	Request passnatRequest `json:"request"`
	Items   []planItem     `json:"plan"`
	ID      string         `json:"planId"`
}

func activeDefault(r alidns.Record) bool {
	return (r.Line == "" || r.Line == "default") && strings.EqualFold(r.Status, "ENABLE")
}

func isTarget(r alidns.Record, req passnatRequest) bool {
	return strings.EqualFold(r.RR, req.RR) && activeDefault(r) && strings.EqualFold(r.Type, "A") && r.Value == req.IP && r.TTL == req.TTL
}

// 按实际可用性选择主记录。没有可用 A 时原地更新旧 CNAME，避免先删后加的空窗。
func rankRecord(rec alidns.Record, req passnatRequest) int {
	if !activeDefault(rec) {
		return 5
	}
	switch strings.ToUpper(rec.Type) {
	case "A":
		if isTarget(rec, req) {
			return 0
		}
		if rec.Value == req.IP {
			return 1
		}
		return 2
	case "CNAME":
		return 3
	case "AAAA":
		return 4
	}
	return 5
}

func planPassnat(records []alidns.Record, req passnatRequest, account string) syncPlan {
	var same []alidns.Record
	for _, rec := range records {
		if strings.EqualFold(rec.RR, req.RR) {
			same = append(same, rec)
		}
	}
	sort.Slice(same, func(i, j int) bool {
		a, b := rankRecord(same[i], req), rankRecord(same[j], req)
		if a == b {
			return same[i].RecordID < same[j].RecordID
		}
		return a < b
	})
	// 将确认绑定到账号、规范化输入和同名记录完整快照，不受 API 返回顺序影响。
	raw, _ := json.Marshal([]any{account, req, same})
	plan := syncPlan{Request: req, ID: fmt.Sprintf("%x", sha256.Sum256(raw))}
	target := fmt.Sprintf("%s.%s 默认线路 A → %s（TTL %d）", req.RR, req.Domain, req.IP, req.TTL)
	if len(same) == 0 || rankRecord(same[0], req) > 3 {
		plan.Items = append(plan.Items, planItem{Kind: "add", Text: "新增 " + target})
	} else {
		first := same[0]
		item := planItem{RecordID: first.RecordID, before: first}
		if isTarget(first, req) {
			item.Kind = "keep"
			item.Text = "已启用 " + target
		} else {
			item.Kind = "update"
			item.Text = fmt.Sprintf("原地更新 %s %s（TTL %d）为 %s", first.Type, first.Value, first.TTL, target)
		}
		plan.Items = append(plan.Items, item)
		same = same[1:]
	}
	for _, rec := range same {
		item := planItem{RecordID: rec.RecordID, before: rec}
		if rankRecord(rec, req) < 5 {
			item.Kind = "delete"
			item.Text = fmt.Sprintf("确认目标可用后删除 %s.%s 默认线路 %s → %s（TTL %d）", req.RR, req.Domain, rec.Type, rec.Value, rec.TTL)
		} else {
			item.Kind = "warn"
			item.Text = fmt.Sprintf("保留 %s.%s %s → %s（线路 %s，状态 %s）", req.RR, req.Domain, rec.Type, rec.Value, rec.Line, rec.Status)
		}
		plan.Items = append(plan.Items, item)
	}
	return plan
}

func (h *Handler) passnatPlan(w http.ResponseWriter, r *http.Request, execute bool) (alidns.API, syncPlan, bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return nil, syncPlan{}, false
	}
	var body struct {
		passnatRequest
		ID string `json:"planId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "请求格式错误", 400)
		return nil, syncPlan{}, false
	}
	req := body.passnatRequest
	req.Domain = strings.TrimSpace(req.Domain)
	req.RR = strings.TrimSpace(req.RR)
	req.IP = strings.TrimSpace(req.IP)
	if req.TTL == 0 {
		req.TTL = 600
	}
	if err := validateRecord(recordRequest{Domain: req.Domain, RR: req.RR, Type: "A", Value: req.IP, TTL: req.TTL}); err != nil {
		http.Error(w, err.Error(), 400)
		return nil, syncPlan{}, false
	}
	req.IP = net.ParseIP(req.IP).To4().String()
	if execute && body.ID == "" {
		http.Error(w, "请先预览变更再确认执行", http.StatusConflict)
		return nil, syncPlan{}, false
	}
	api, cred, err := h.client()
	if err != nil {
		writeErr(w, err)
		return nil, syncPlan{}, false
	}
	records, err := api.DescribeDomainRecords(req.Domain)
	if err != nil {
		writeErr(w, err)
		return nil, syncPlan{}, false
	}
	plan := planPassnat(records, req, cred.ID)
	if execute && plan.ID != body.ID {
		http.Error(w, "输入或解析记录已变化，未执行任何操作，请重新预览", http.StatusConflict)
		return nil, syncPlan{}, false
	}
	return api, plan, true
}

func (h *Handler) apiPassnatPreview(w http.ResponseWriter, r *http.Request) {
	_, plan, ok := h.passnatPlan(w, r, false)
	if ok {
		writeJSON(w, plan)
	}
}

// 每次删除前复查旧值和目标，包含执行中外部变更及云端尚未生效的情形。
func verifySync(api alidns.API, req passnatRequest, targetID string, remove *alidns.Record) error {
	records, err := api.DescribeDomainRecords(req.Domain)
	if err != nil {
		return fmt.Errorf("无法复查解析状态，请刷新核对：%w", err)
	}
	ready, unchanged := false, remove == nil
	for _, rec := range records {
		if rec.RecordID == targetID && isTarget(rec, req) {
			ready = true
		}
		if remove != nil && rec == *remove && rec.RecordID != targetID {
			unchanged = true
		}
	}
	if !ready || targetID == "" {
		return errors.New("尚未确认目标 A 记录已启用，已停止清理，请刷新后核对")
	}
	if !unchanged {
		return errors.New("待删除记录已变化，已停止清理，请重新预览")
	}
	return nil
}

func (h *Handler) apiPassnatExecute(w http.ResponseWriter, r *http.Request) {
	api, plan, ok := h.passnatPlan(w, r, true)
	if !ok {
		return
	}
	req := plan.Request
	type result struct {
		planItem
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	results := []result{}
	targetID := plan.Items[0].RecordID
	for _, item := range plan.Items {
		var err error
		switch item.Kind {
		case "keep", "warn":
			results = append(results, result{planItem: item, OK: true})
			continue
		case "add":
			targetID, err = api.AddDomainRecord(req.Domain, req.RR, "A", req.IP, req.TTL, "default")
		case "update":
			err = api.UpdateDomainRecord(item.RecordID, req.RR, "A", req.IP, req.TTL, "default")
		case "delete":
			if err = verifySync(api, req, targetID, &item.before); err == nil {
				err = api.DeleteDomainRecord(item.RecordID)
			}
		}
		if err == nil && (item.Kind == "add" || item.Kind == "update") {
			err = verifySync(api, req, targetID, nil)
		}
		h.Store.AppendChange(store.Change{Actor: actorOf(r), Action: "passnat-" + item.Kind, Domain: req.Domain, Detail: item.Text, OK: err == nil, Error: errText(err)})
		results = append(results, result{planItem: item, OK: err == nil, Error: errText(err)})
		if err != nil {
			break
		}
	}
	writeJSON(w, map[string]any{"request": req, "results": results})
}
