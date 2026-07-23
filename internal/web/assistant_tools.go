package web

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

const maxAssistantToolIterations = 5

// registerAssistantTools creates a tool registry with platform-aware tools
// that the security assistant can call via the XML tool-call convention.
func (s *Server) registerAssistantTools() *tools.Registry {
	reg := tools.NewRegistry()

	// ── list_scans ──────────────────────────────────────────────────
	reg.Register(&tools.Tool{
		Name:        "list_scans",
		Description: "列出平台上最近的扫描实例，包括状态、目标、漏洞数量等信息。用于查看平台上的扫描任务概况。",
		Parameters: []tools.Parameter{
			{Name: "status_filter", Description: "按状态过滤：saved(已保存)、running(运行中)、paused(暂停)、finished(已完成)、stopped(已停止)，不填则返回全部", Required: false},
		},
		Execute: func(args map[string]string) (tools.Result, error) {
			statusFilter := strings.ToLower(strings.TrimSpace(args["status_filter"]))
			var b strings.Builder

			s.instancesMu.RLock()
			defer s.instancesMu.RUnlock()

			if len(s.instances) == 0 {
				return tools.Result{
					Output:  "平台上暂无线程实例。你可以使用 create_scan 工具创建新的扫描任务。",
					Success: true,
				}, nil
			}

			b.WriteString(fmt.Sprintf("平台共有 %d 个扫描实例：\n\n", len(s.instances)))
			count := 0
			for id, inst := range s.instances {
				if statusFilter != "" && strings.ToLower(inst.Status) != statusFilter {
					continue
				}
				name := inst.Name
				if name == "" {
					name = id[:12]
				}
				count++
				b.WriteString(fmt.Sprintf("- **%s** (ID: %s)\n", name, id))
				b.WriteString(fmt.Sprintf("  - 目标: %s\n", truncStr(inst.Targets, 120)))
				b.WriteString(fmt.Sprintf("  - 状态: %s | 漏洞数: %d\n", inst.Status, inst.VulnCount))
				if inst.StartedAt != "" {
					b.WriteString(fmt.Sprintf("  - 开始时间: %s\n", inst.StartedAt))
				}
				b.WriteString("\n")
			}

			if count == 0 && statusFilter != "" {
				b.WriteString(fmt.Sprintf("没有状态为 '%s' 的扫描实例。\n", statusFilter))
			}

			return tools.Result{Output: b.String(), Success: true}, nil
		},
	})

	// ── create_scan ─────────────────────────────────────────────────
	reg.Register(&tools.Tool{
		Name:        "create_scan",
		Description: "创建新的渗透测试扫描任务（保存模式，不会自动开始执行）。创建后告诉用户扫描已创建，用户可以在扫描页面查看并手动启动。",
		Parameters: []tools.Parameter{
			{Name: "targets", Description: "扫描目标，必须是用户明确指定的真实域名、IP地址或IP段，多个目标用逗号分隔。例如：example.com,192.168.1.0/24。如果用户没有提供具体目标，绝对不能调用此工具，应该先向用户询问目标。", Required: true},
			{Name: "name", Description: "扫描任务名称，用于识别", Required: false},
			{Name: "instruction", Description: "自定义扫描指令，告诉渗透测试 Agent 重点关注哪些方面（如：重点测试登录安全、API接口、SQL注入等）", Required: false},
			{Name: "scan_mode", Description: "扫描模式：single(单目标扫描) 或 wildcard(子域名通配符扫描)，默认为 single", Required: false},
		},
		Execute: func(args map[string]string) (tools.Result, error) {
			targetsRaw := strings.TrimSpace(args["targets"])
			if targetsRaw == "" {
				return tools.Result{Error: "扫描目标不能为空。请先向用户询问需要扫描的目标（域名、IP地址或IP段），然后再创建任务。", Success: false}, nil
			}

			targetList := splitAndTrim(targetsRaw)
			if len(targetList) == 0 {
				return tools.Result{Error: "扫描目标不能为空。请先向用户询问需要扫描的目标（域名、IP地址或IP段），然后再创建任务。", Success: false}, nil
			}

			// Validate that targets look like real addresses, not placeholder values.
			for _, t := range targetList {
				if !isValidScanTarget(t) {
					return tools.Result{
						Error: fmt.Sprintf("目标 '%s' 不是有效的扫描目标格式。请向用户确认正确的域名、IP地址或IP段。不要使用占位符或示例地址。", t),
						Success: false,
					}, nil
				}
			}

			name := strings.TrimSpace(args["name"])
			instruction := strings.TrimSpace(args["instruction"])
			scanMode := strings.TrimSpace(args["scan_mode"])
			if scanMode == "" {
				scanMode = "single"
			}
			if scanMode != "single" && scanMode != "wildcard" {
				scanMode = "single"
			}

			instanceID := randomSlug()
			now := time.Now().Format(time.RFC3339Nano)
			targetStr := strings.Join(targetList, ", ")

			inst := &ScanInstance{
				ID:          instanceID,
				Name:        name,
				Targets:     targetStr,
				Status:      "saved",
				StartedAt:   now,
				ScanMode:    scanMode,
				Instruction: instruction,
			}

			// Save LLM config for when the user starts the scan
			cfgCopy := *s.cfg
			inst.chatCfg = &cfgCopy

			s.instancesMu.Lock()
			s.instances[instanceID] = inst
			s.instancesMu.Unlock()

			// Persist to disk so saved targets survive restarts
			savedDir := filepath.Join(s.dataDir, "_saved", instanceID)
			if err := os.MkdirAll(savedDir, 0755); err != nil {
				log.Printf("[assistant-tool] failed to create saved dir %s: %v", savedDir, err)
			} else {
				rec := &ScanRecord{
					ID:          instanceID,
					Name:        name,
					Target:      targetStr,
					Status:      "saved",
					StartedAt:   now,
					ScanMode:    scanMode,
					Instruction: instruction,
				}
				s.saveScanRecordTo(rec, savedDir)
			}

			// Notify UI
			s.broadcastDashboard(WSEvent{
				Type:    "instance_started",
				Content: instanceID,
			})

			resultStr := fmt.Sprintf("✅ 扫描任务创建成功！\n- **任务 ID**: %s\n- **名称**: %s\n- **目标**: %s\n- **模式**: %s\n- **指令**: %s\n- **状态**: 已保存（未启动）\n\n用户可以在扫描管理页面查看并手动启动此任务。",
				instanceID,
				nameOrDefault(name),
				targetStr,
				scanMode,
				instructionOrDefault(instruction))

			return tools.Result{
				Output:  resultStr,
				Success: true,
				Metadata: map[string]any{
					"scan_id":  instanceID,
					"name":     name,
					"targets":  targetStr,
					"scan_mode": scanMode,
				},
			}, nil
		},
	})

	// ── check_scan_status ───────────────────────────────────────────
	reg.Register(&tools.Tool{
		Name:        "check_scan_status",
		Description: "查询指定扫描任务的详细状态，包括当前进度、发现的漏洞数量、运行时间等信息。",
		Parameters: []tools.Parameter{
			{Name: "scan_id", Description: "扫描任务 ID", Required: true},
		},
		Execute: func(args map[string]string) (tools.Result, error) {
			scanID := strings.TrimSpace(args["scan_id"])
			if scanID == "" {
				return tools.Result{Error: "scan_id 参数不能为空", Success: false}, nil
			}

			s.instancesMu.RLock()
			inst := s.instances[scanID]
			s.instancesMu.RUnlock()

			if inst == nil {
				return tools.Result{
					Output:  fmt.Sprintf("未找到 ID 为 '%s' 的扫描任务。请使用 list_scans 查看可用任务列表。", scanID),
					Success: true,
				}, nil
			}

			name := inst.Name
			if name == "" {
				name = inst.ID[:12]
			}

			var b strings.Builder
			b.WriteString(fmt.Sprintf("## 扫描任务: %s\n\n", name))
			b.WriteString(fmt.Sprintf("- **ID**: %s\n", inst.ID))
			b.WriteString(fmt.Sprintf("- **目标**: %s\n", inst.Targets))
			b.WriteString(fmt.Sprintf("- **状态**: %s\n", inst.Status))
			b.WriteString(fmt.Sprintf("- **模式**: %s\n", inst.ScanMode))
			b.WriteString(fmt.Sprintf("- **漏洞总数**: %d\n", inst.VulnCount))
			b.WriteString(fmt.Sprintf("- **工具调用数**: %d\n", inst.ToolCalls))
			b.WriteString(fmt.Sprintf("- **迭代次数**: %d\n", inst.Iterations))
			if inst.StartedAt != "" {
				b.WriteString(fmt.Sprintf("- **开始时间**: %s\n", inst.StartedAt))
			}
			if inst.FinishedAt != "" {
				b.WriteString(fmt.Sprintf("- **完成时间**: %s\n", inst.FinishedAt))
			}
			if inst.Instruction != "" {
				b.WriteString(fmt.Sprintf("- **用户指令**: %s\n", inst.Instruction))
			}

			return tools.Result{Output: b.String(), Success: true}, nil
		},
	})

	// ── get_scan_vulnerabilities ────────────────────────────────────
	reg.Register(&tools.Tool{
		Name:        "get_scan_vulnerabilities",
		Description: "获取已完成扫描的漏洞详情，包括漏洞标题、严重程度、CVSS评分、CWE编号、描述和修复建议。",
		Parameters: []tools.Parameter{
			{Name: "scan_id", Description: "扫描任务 ID", Required: true},
			{Name: "severity_filter", Description: "按严重程度过滤：critical(严重)、high(高危)、medium(中危)、low(低危)、info(信息)，不填则返回全部", Required: false},
		},
		Execute: func(args map[string]string) (tools.Result, error) {
			scanID := strings.TrimSpace(args["scan_id"])
			if scanID == "" {
				return tools.Result{Error: "scan_id 参数不能为空", Success: false}, nil
			}

			severityFilter := strings.ToLower(strings.TrimSpace(args["severity_filter"]))

			s.instancesMu.RLock()
			inst := s.instances[scanID]
			s.instancesMu.RUnlock()

			if inst == nil {
				return tools.Result{
					Output:  fmt.Sprintf("未找到 ID 为 '%s' 的扫描任务。请使用 list_scans 查看可用任务列表。", scanID),
					Success: true,
				}, nil
			}

			if inst.Status != "finished" && inst.Status != "stopped" {
				return tools.Result{
					Output:  fmt.Sprintf("扫描任务 '%s' 尚未完成（当前状态: %s），请等待扫描完成后再查看漏洞详情。", scanID, inst.Status),
					Success: true,
				}, nil
			}

			if len(inst.Vulns) == 0 {
				return tools.Result{
					Output:  fmt.Sprintf("扫描任务 '%s' 的目标 %s 未发现漏洞。", scanID, inst.Targets),
					Success: true,
				}, nil
			}

			var b strings.Builder
			b.WriteString(fmt.Sprintf("## 扫描漏洞报告\n**任务**: %s | **目标**: %s | **漏洞总数**: %d\n\n", scanID, inst.Targets, inst.VulnCount))

			shown := 0
			for i, v := range inst.Vulns {
				if severityFilter != "" && strings.ToLower(v.Severity) != severityFilter {
					continue
				}
				if i >= 30 {
					b.WriteString(fmt.Sprintf("\n> ... 还有 %d 个漏洞未列出\n", len(inst.Vulns)-i))
					break
				}
				shown++
				b.WriteString(fmt.Sprintf("### #%d [%s] %s\n", i+1, strings.ToUpper(v.Severity), v.Title))
				if v.Endpoint != "" {
					b.WriteString(fmt.Sprintf("- **端点**: %s\n", v.Endpoint))
				}
				if v.CVSS > 0 {
					b.WriteString(fmt.Sprintf("- **CVSS**: %.1f", v.CVSS))
					if v.CVSSVector != "" {
						b.WriteString(fmt.Sprintf(" (%s)", v.CVSSVector))
					}
					b.WriteString("\n")
				}
				if v.CWE != "" {
					b.WriteString(fmt.Sprintf("- **CWE**: %s\n", v.CWE))
				}
				if v.Description != "" {
					b.WriteString(fmt.Sprintf("- **描述**: %s\n", truncStr(v.Description, 400)))
				}
				if v.Remediation != "" {
					b.WriteString(fmt.Sprintf("- **修复建议**: %s\n", truncStr(v.Remediation, 400)))
				}
				b.WriteString("\n")
			}

			if shown == 0 && severityFilter != "" {
				b.WriteString(fmt.Sprintf("没有严重程度为 '%s' 的漏洞。\n", severityFilter))
			}

			return tools.Result{Output: b.String(), Success: true}, nil
		},
	})

	return reg
}

// ── helpers ───────────────────────────────────────────────────────────

func splitAndTrim(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func nameOrDefault(name string) string {
	if name == "" {
		return "(未命名)"
	}
	return name
}

func instructionOrDefault(inst string) string {
	if inst == "" {
		return "(未指定)"
	}
	return inst
}

// isValidScanTarget checks if a target string looks like a real scan target
// (domain, IP address, or CIDR range) rather than a placeholder or made-up value.
func isValidScanTarget(target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}

	// Block common placeholder/example values that LLMs tend to hallucinate.
	lower := strings.ToLower(target)
	blockedPrefixes := []string{
		"example.", "test.", "localhost", "placeholder", "unknown",
		"your-domain", "yourdomain", "your-target", "your-ip",
		"target.com", "target.org", "mysite.", "myapp.", "my-site",
		"scan-target", "scan-target.com",
		"changeme", "replaceme", "todo", "xxx", "dummy",
		"foobar.com", "foo.com", "bar.com", "baz.com",
	}
	for _, prefix := range blockedPrefixes {
		if strings.HasPrefix(lower, prefix) || lower == prefix {
			return false
		}
	}

	// If it's an IP address or CIDR range, validate the format.
	if strings.Contains(target, "/") {
		// CIDR notation — must be a valid IP prefix
		parts := strings.SplitN(target, "/", 2)
		if !isValidIP(parts[0]) {
			return false
		}
		return true
	}

	// If it's a bare IP address (no dots or contains only digits/dots).
	if isAllDigitsOrDots(target) {
		return isValidIP(target)
	}

	// Must look like a domain: contains at least one dot, not just numbers.
	if !strings.Contains(target, ".") {
		return false
	}

	// Domain should have at least a TLD-like suffix.
	parts := strings.Split(target, ".")
	if len(parts) < 2 {
		return false
	}
	last := parts[len(parts)-1]
	if len(last) < 2 || len(last) > 12 {
		return false
	}

	return true
}

// isValidIP checks if a string is a valid IPv4 or IPv6 address.
func isValidIP(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	// Simple validation: IPv4 should have 4 octets separated by dots.
	if strings.Contains(s, ".") {
		parts := strings.Split(s, ".")
		if len(parts) != 4 {
			return false
		}
		for _, p := range parts {
			if len(p) == 0 || len(p) > 3 {
				return false
			}
			for _, c := range p {
				if c < '0' || c > '9' {
					return false
				}
			}
			// Parse as number and check range
			n := 0
			for _, c := range p {
				n = n*10 + int(c-'0')
			}
			if n > 255 {
				return false
			}
		}
		return true
	}
	// IPv6 — accept anything with colons that looks reasonable.
	if strings.Contains(s, ":") {
		return true
	}
	return false
}

// isAllDigitsOrDots checks if a string contains only digits and dots.
func isAllDigitsOrDots(s string) bool {
	for _, c := range s {
		if c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}
