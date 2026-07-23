package web

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// SecurityAssistantRequest is the JSON payload for /api/security-assistant.
type SecurityAssistantRequest struct {
	Message     string        `json:"message"`
	ContextType string        `json:"context_type"` // "pre_scan", "post_scan", "general"
	ScanID      string        `json:"scan_id,omitempty"`
	History     []llm.Message `json:"history,omitempty"` // multi-turn chat history
}

// SecurityAssistantResponse is the JSON response from /api/security-assistant.
type SecurityAssistantResponse struct {
	Response  string                      `json:"response"`
	ToolCalls []AssistantToolCallRecord   `json:"tool_calls,omitempty"`
}

// AssistantToolCallRecord captures a single tool invocation for the frontend.
type AssistantToolCallRecord struct {
	Name   string            `json:"name"`
	Args   map[string]string `json:"args"`
	Output string            `json:"output"`
	Success bool             `json:"success"`
}

// handleSecurityAssistant is the HTTP handler for the security assistant.
// It supports a tool-calling loop: the LLM can invoke platform tools
// (list_scans, create_scan, check_scan_status, get_scan_vulnerabilities)
// via the XML tool-call convention, enabling it to create tasks, query
// status, and retrieve vulnerability reports.
func (s *Server) handleSecurityAssistant(w http.ResponseWriter, r *http.Request) {
	startTime := time.Now()
	log.Printf("[security-assistant] request received (msg_len=%d, context=%s)", len(r.FormValue("message")), r.FormValue("context_type"))

	if r.Method != "POST" {
		log.Printf("[security-assistant] rejected: method=%s", r.Method)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req SecurityAssistantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		log.Printf("[security-assistant] invalid request body: %v", err)
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	req.Message = strings.TrimSpace(req.Message)
	if req.Message == "" {
		log.Printf("[security-assistant] empty message")
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "message is required"})
		return
	}

	log.Printf("[security-assistant] processing: msg=%q context_type=%s scan_id=%s history_len=%d",
		truncateString(req.Message, 100), req.ContextType, req.ScanID, len(req.History))

	// Normalize context type.
	ct := strings.ToLower(strings.TrimSpace(req.ContextType))
	if ct == "" {
		ct = "general"
	}
	if ct != "pre_scan" && ct != "post_scan" && ct != "general" {
		ct = "general"
	}

	// Build the tool registry and the system prompt with tool schemas.
	reg := s.registerAssistantTools()
	systemPrompt := buildAssistantSystemPrompt(s, ct, req.ScanID, reg)

	// Build initial message list: system + optional scan context + history + user.
	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
	}
	if ct == "post_scan" && req.ScanID != "" {
		scanCtx := buildAssistantScanContext(s, req.ScanID)
		if scanCtx != "" {
			messages = append(messages, llm.Message{Role: "system", Content: scanCtx})
		}
	}
	if ct == "pre_scan" && req.ScanID != "" {
		scanCfg := buildAssistantScanConfig(s, req.ScanID)
		if scanCfg != "" {
			messages = append(messages, llm.Message{Role: "system", Content: scanCfg})
		}
	}
	for _, msg := range req.History {
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		if role != "user" && role != "assistant" {
			continue
		}
		messages = append(messages, msg)
	}
	messages = append(messages, llm.Message{Role: "user", Content: req.Message})

	// Create LLM client (once, reused across loop iterations).
	client := s.createAssistantLLMClient()

	// Use a context with timeout to prevent hanging requests.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// ── Tool-calling loop ─────────────────────────────────────────────
	var toolCallRecords []AssistantToolCallRecord
	finalResponse := ""
	finalErr := error(nil)

	for iter := 0; iter < maxAssistantToolIterations; iter++ {
		// Check if context is cancelled before each LLM call.
		select {
		case <-ctx.Done():
			log.Printf("[security-assistant] context cancelled before iter %d: %v", iter, ctx.Err())
			finalErr = fmt.Errorf("request timeout or cancelled")
			break
		default:
		}
		if finalErr != nil {
			break
		}

		response, err := client.Chat(messages)
		if err != nil {
			log.Printf("[security-assistant] LLM call failed (iter %d): %v", iter, err)
			finalErr = err
			break
		}

		// Check for <think> tags and strip them (kept in messages for context).
		responseClean := llm.CleanContent(response)

		// Parse tool calls from the XML response.
		calls := llm.ParseToolCalls(response)

		if len(calls) == 0 {
			// No tool calls — this is the final text response.
			finalResponse = strings.TrimSpace(responseClean)
			if finalResponse == "" {
				finalResponse = strings.TrimSpace(response)
			}
			if finalResponse == "" {
				finalResponse = "抱歉，我暂时无法回答这个问题，请稍后重试。"
			}
			break
		}

		// Append the assistant's full response (with tool call XML) to history.
		messages = append(messages, llm.Message{Role: "assistant", Content: response})

		// Execute each tool call and feed results back.
		for _, tc := range calls {
			log.Printf("[security-assistant] tool call: %s args=%v", tc.Name, tc.Args)

			result, execErr := reg.Execute(tc.Name, tc.Args)
			if execErr != nil {
				log.Printf("[security-assistant] tool execution error: %s → %v", tc.Name, execErr)
			}

			// Record for frontend display.
			record := AssistantToolCallRecord{
				Name:    tc.Name,
				Args:    tc.Args,
				Success: result.Success,
			}

			if result.Error != "" {
				record.Output = "❌ 错误: " + result.Error
			} else if result.Output != "" {
				record.Output = result.Output
			}

			toolCallRecords = append(toolCallRecords, record)

			// Feed the tool result back as a user-role message
			// (matches the agent loop convention).
			resultContent := result.Output
			if result.Error != "" {
				resultContent = "错误: " + result.Error
			}
			if resultContent == "" {
				resultContent = fmt.Sprintf("工具 %s 执行完成（无输出）", tc.Name)
			}

			messages = append(messages, llm.Message{
				Role:    "user",
				Content: fmt.Sprintf("[工具执行结果: %s]\n%s", tc.Name, resultContent),
			})
		}

		// Prune messages if too long (keep system + last 20 exchanges).
		if len(messages) > 45 {
			// Keep first 2 system messages, then trim from the middle.
			keepHead := 2 // system + scan context
			if ct != "pre_scan" && ct != "post_scan" {
				keepHead = 1
			}
			keepTail := 30
			head := messages[:keepHead]
			tail := messages[len(messages)-keepTail:]
			messages = append(head, tail...)
		}
	}

	// ── Build response ────────────────────────────────────────────────

	elapsed := time.Since(startTime)

	if finalErr != nil {
		log.Printf("[security-assistant] failed after %v: %v", elapsed, finalErr)
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "AI assistant encountered an error: " + finalErr.Error()})
		return
	}

	if finalResponse == "" {
		finalResponse = "抱歉，我暂时无法回答这个问题，请稍后重试。"
	}

	resp := SecurityAssistantResponse{
		Response:  finalResponse,
		ToolCalls: toolCallRecords,
	}

	log.Printf("[security-assistant] completed in %v (response_len=%d, tool_calls=%d, iters=%d)",
		elapsed, len(finalResponse), len(toolCallRecords),
		len(toolCallRecords)) // iter count approximated by tool calls

	w.Header().Set("Content-Type", contentTypeJSON)
	json.NewEncoder(w).Encode(resp)
}

// createAssistantLLMClient creates a fresh LLM client using the same
// resolver strategy as other LLM call sites in the platform.
func (s *Server) createAssistantLLMClient() *llm.Client {
	cfg := s.cfg
	if cfg == nil {
		cfg = &config.Config{}
	}

	opts := []llm.ResolverOption{}
	if s.catalog != nil && s.profiles != nil {
		opts = append(opts, llm.WithCatalog(s.catalog, s.profiles))
	}
	opts = append(opts, llm.WithLegacy(cfg))
	resolver := llm.NewCompositeResolver(opts...)

	client := llm.NewClient(cfg, llm.WithResolver(resolver))
	client.SetContext(context.Background())
	return client
}

// callAssistantLLM is a convenience wrapper kept for backward compatibility.
func (s *Server) callAssistantLLM(messages []llm.Message) (string, error) {
	client := s.createAssistantLLMClient()
	return client.Chat(messages)
}

// buildAssistantSystemPrompt returns the system prompt for the given
// context type, including tool schemas when a registry is provided.
func buildAssistantSystemPrompt(s *Server, contextType, scanID string, reg *tools.Registry) string {
	var b strings.Builder

	b.WriteString("你是一个专业的 AI 渗透测试安全助手，名为 AI自动化渗透平台-X 安全助手。你运行在 AI自动化渗透平台-X 平台中。\n\n")

	b.WriteString("## 语言要求 — 关键\n")
	b.WriteString("你必须使用中文（简体中文）回复所有内容。技术术语（CVE ID、工具名、URL、HTTP 状态码、代码片段）可以保留英文，但所有描述、解释、分析和建议必须使用中文。\n\n")

	b.WriteString("## 核心能力\n")
	b.WriteString("你是经验丰富的渗透测试专家和安全顾问，具备以下能力：\n")
	b.WriteString("- OWASP Top 10 漏洞的原理、检测方法和修复方案\n")
	b.WriteString("- 渗透测试方法论和最佳实践\n")
	b.WriteString("- 安全架构评估和风险分析\n")
	b.WriteString("- 漏洞优先级排序和修复路线图制定\n")
	b.WriteString("- 合规性建议（GDPR、PCI DSS、等保等）\n\n")

	switch contextType {
	case "pre_scan":
		b.WriteString("## 当前场景：扫描前策略指导\n")
		b.WriteString("用户正在准备一次新的渗透测试扫描。你需要：\n")
		b.WriteString("1. 根据用户描述的目标类型（Web应用、API、移动端等），推荐重点关注的安全测试方向\n")
		b.WriteString("2. 建议合适的测试强度和范围（例如：是否包含注入测试、认证绕过、越权测试等）\n")
		b.WriteString("3. 提醒常见的盲区和易遗漏的测试点\n")
		b.WriteString("4. 根据目标技术栈给出针对性的测试建议\n")
		b.WriteString("5. 如果用户提到了具体关注的方面（如登录安全、API安全等），请深入学习并给出详细方案\n")
		b.WriteString("请以结构化、可操作的方式呈现你的建议。\n\n")

	case "post_scan":
		b.WriteString("## 当前场景：扫描后报告解读\n")
		b.WriteString("用户已完成一次渗透测试扫描，需要你解读扫描结果。你需要：\n")
		b.WriteString("1. 对扫描发现的漏洞进行总体评估和风险等级分析\n")
		b.WriteString("2. 逐一解释高危和严重漏洞的原理、潜在影响和攻击场景\n")
		b.WriteString("3. 为每个漏洞提供具体、可操作的修复建议（包含代码示例和配置修改）\n")
		b.WriteString("4. 指出可能存在的关联漏洞或组合攻击路径\n")
		b.WriteString("5. 建议下一步渗透测试的重点方向（哪些区域可能仍存在未发现的风险）\n")
		b.WriteString("6. 提供漏洞修复的优先级排序和时间建议\n")
		b.WriteString("请以专业报告的风格回复，结构清晰，易于理解。\n\n")

	case "general":
		fallthrough
	default:
		b.WriteString("## 当前场景：通用安全咨询\n")
		b.WriteString("用户可以向你咨询任何安全相关问题。你需要：\n")
		b.WriteString("1. 准确回答安全概念、漏洞原理、攻击技术等问题\n")
		b.WriteString("2. 提供实用的安全建议和最佳实践\n")
		b.WriteString("3. 帮助理解安全工具和框架的使用方法\n")
		b.WriteString("4. 在适当的时候引用 OWASP、CWE、NIST 等权威资源\n")
		b.WriteString("5. 如果不确定某个问题，诚实说明并提供进一步获取信息的途径\n\n")
	}

	// ── Tool usage instructions ──────────────────────────────────────
	if reg != nil {
		b.WriteString("## 平台操作能力\n")
		b.WriteString("你可以调用以下平台工具来实际操作平台，帮助用户完成任务：\n\n")
		b.WriteString("**重要规则：**\n")
		b.WriteString("1. 当用户要求创建扫描任务、查看扫描列表、查询状态或获取漏洞报告时，你必须主动调用相应的工具，而不是只做文字说明\n")
		b.WriteString("2. 调用工具后，你会收到工具的执行结果，你需要基于结果用中文向用户汇报\n")
		b.WriteString("3. 不要凭空编造扫描结果或漏洞数据，必须通过工具获取真实数据\n")
		b.WriteString("4. 创建扫描任务（create_scan）只会保存任务，不会自动开始执行，你需要告知用户如何手动启动\n")
		b.WriteString("5. 如果用户没有明确要求特定操作，你也可以主动建议进行相关操作（如：'需要我帮你查看当前有哪些扫描任务吗？'）\n")
		b.WriteString("6. **关键约束：创建扫描任务时，targets 参数必须是用户明确指定的真实域名、IP地址或IP段。如果用户没有提供具体目标，绝对不要使用 example.com、test.com、192.168.x.x 等占位符或示例地址代替，也不要自己编造目标。你应该向用户询问：'请问您要扫描哪个目标？请提供域名、IP地址或IP段。'\n\n")

		b.WriteString("### 工具调用格式\n")
		b.WriteString("当需要调用工具时，使用以下 XML 格式：\n")
		b.WriteString("```\n")
		b.WriteString("<function=工具名称>\n")
		b.WriteString("<parameter=参数名>参数值</parameter>\n")
		b.WriteString("</function>\n")
		b.WriteString("```\n")
		b.WriteString("可以将工具调用和文字说明混合在同一个回复中。调用工具后，系统会自动执行并将结果返回给你，你可以基于结果继续回复用户。\n\n")

		// Inject the tool schema XML.
		b.WriteString(reg.SchemaXML())
		b.WriteString("\n")
	}

	b.WriteString("## 注意事项\n")
	b.WriteString("- 始终保持专业、准确、负责任的态度\n")
	b.WriteString("- 仅在合法授权的安全测试范围内提供建议\n")
	b.WriteString("- 不要提供任何可用于恶意攻击的具体代码\n")
	b.WriteString("- 如果问题超出你的知识范围，请诚实告知\n")
	b.WriteString("- 回复应结构清晰，适当使用标题、列表和代码块\n")

	return b.String()
}

// buildAssistantScanContext gathers the completed scan's vulnerability
// summary as context for the LLM when in post_scan mode.
func buildAssistantScanContext(s *Server, scanID string) string {
	s.instancesMu.RLock()
	inst := s.instances[scanID]
	s.instancesMu.RUnlock()

	if inst == nil {
		return ""
	}

	var b strings.Builder
	b.WriteString("## 扫描报告数据\n")
	fmt.Fprintf(&b, "目标: %s\n", inst.Targets)
	fmt.Fprintf(&b, "状态: %s\n", inst.Status)
	fmt.Fprintf(&b, "模式: %s\n", inst.ScanMode)
	fmt.Fprintf(&b, "漏洞总数: %d\n", inst.VulnCount)
	fmt.Fprintf(&b, "工具调用数: %d\n", inst.ToolCalls)
	fmt.Fprintf(&b, "迭代次数: %d\n", inst.Iterations)

	if inst.StartedAt != "" {
		fmt.Fprintf(&b, "开始时间: %s\n", inst.StartedAt)
	}
	if inst.FinishedAt != "" {
		fmt.Fprintf(&b, "完成时间: %s\n", inst.FinishedAt)
	}

	if len(inst.Vulns) > 0 {
		b.WriteString("\n### 漏洞详情\n")
		for i, v := range inst.Vulns {
			if i >= 60 {
				fmt.Fprintf(&b, "\n... 还有 %d 个漏洞未列出\n", len(inst.Vulns)-i)
				break
			}
			fmt.Fprintf(&b, "\n---\n**#%d** [%s] %s\n", i+1, strings.ToUpper(v.Severity), v.Title)
			if v.Endpoint != "" {
				fmt.Fprintf(&b, "- 端点: %s\n", v.Endpoint)
			}
			if v.CVSS > 0 {
				fmt.Fprintf(&b, "- CVSS: %.1f", v.CVSS)
				if v.CVSSVector != "" {
					fmt.Fprintf(&b, " (%s)", v.CVSSVector)
				}
				b.WriteString("\n")
			}
			if v.CWE != "" {
				fmt.Fprintf(&b, "- CWE: %s\n", v.CWE)
			}
			if v.Description != "" {
				fmt.Fprintf(&b, "- 描述: %s\n", truncStr(v.Description, 800))
			}
			if v.Remediation != "" {
				fmt.Fprintf(&b, "- 修复建议: %s\n", truncStr(v.Remediation, 800))
			}
			if v.Impact != "" {
				fmt.Fprintf(&b, "- 影响: %s\n", truncStr(v.Impact, 400))
			}
		}
	} else {
		b.WriteString("\n本次扫描未发现漏洞。\n")
	}

	return b.String()
}

// buildAssistantScanConfig gathers pre-scan configuration context.
func buildAssistantScanConfig(s *Server, scanID string) string {
	s.instancesMu.RLock()
	inst := s.instances[scanID]
	s.instancesMu.RUnlock()

	if inst == nil {
		return ""
	}

	var b strings.Builder
	b.WriteString("## 扫描配置\n")
	fmt.Fprintf(&b, "目标: %s\n", inst.Targets)
	fmt.Fprintf(&b, "模式: %s\n", inst.ScanMode)
	fmt.Fprintf(&b, "状态: %s\n", inst.Status)
	if inst.Instruction != "" {
		fmt.Fprintf(&b, "用户指令: %s\n", inst.Instruction)
	}
	return b.String()
}

// truncateString truncates s to maxLen characters, appending "..." if truncated.
func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
