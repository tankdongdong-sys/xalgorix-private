// Package vulnmatch provides the vuln_match tool for querying Exploit-DB
// via searchsploit to find known vulnerabilities and PoC exploits for a
// specific product and version. It returns structured information — CVE IDs,
// exploit descriptions, file paths, and manual testing guidance — but NEVER
// executes any exploit code automatically.
package vulnmatch

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

const maxOutputLen = 10000
const maxExploits = 20

// exploitEntry represents a single searchsploit result.
type exploitEntry struct {
	Title string
	Path  string // relative to /usr/share/exploitdb/
	CVE   string // extracted CVE ID if present
}

// cvePattern matches CVE identifiers like CVE-2021-41773.
var cvePattern = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// Register adds the vuln_match tool to the registry.
func Register(r *tools.Registry) {
	r.Register(&tools.Tool{
		Name: "vuln_match",
		Description: `Query Exploit-DB for known vulnerabilities and PoC exploits matching a product/version.

This tool runs searchsploit to find publicly disclosed exploits, then returns structured results including CVE identifiers, exploit descriptions, local file paths, and guidance for manual review and testing.

CRITICAL: This tool is READ-ONLY. It only searches a local exploit database and returns information. It does NOT execute any exploit code. All exploit scripts must be manually reviewed and executed by the human operator.

Use this tool after identifying a target's technology stack to discover known vulnerabilities for those specific product versions.`,
		Parameters: []tools.Parameter{
			{
				Name:        "product",
				Description: "Product name with optional version for exploit search. Use the exact product name from technology detection (e.g., 'Apache 2.4.49', 'WordPress 6.2', 'OpenSSH 8.2p1', 'php 8.1'). For broader searches, omit the version number. For multiple products, search one at a time.",
				Required:    true,
			},
		},
		Execute: func(args map[string]string) (tools.Result, error) {
			product := strings.TrimSpace(args["product"])
			if product == "" {
				return tools.Result{Output: "Error: 'product' parameter is required. Provide a product/software name (e.g., 'Apache 2.4.49')."}, nil
			}
			return runVulnMatch(product)
		},
	})
}

// runVulnMatch executes searchsploit and returns formatted results.
func runVulnMatch(product string) (tools.Result, error) {
	// Verify searchsploit is available
	if _, err := exec.LookPath("searchsploit"); err != nil {
		return tools.Result{
			Output: "[searchsploit not found] Install with: apt-get install exploitdb\nOr: git clone https://gitlab.com/exploit-database/exploitdb.git /usr/share/exploitdb",
		}, nil
	}

	// Ensure the DB exists and is readable
	dbPath := "/usr/share/exploitdb/files_exploits.csv"
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return tools.Result{
			Output: "[Exploit-DB database not found] Run: searchsploit -u  (to download/update the database)",
		}, nil
	}

	// Run searchsploit with the product query
	cmd := exec.Command("searchsploit", product, "--exclude=Shellcodes")
	cmd.Env = append(os.Environ(), "HOME=/root")
	out, err := cmd.CombinedOutput()
	output := string(out)

	// searchsploit may return non-zero even with results, so check output content
	results := parseSearchSploitOutput(output)

	if len(results) == 0 {
		// Try a broader search without version suffix
		parts := strings.SplitN(product, " ", 2)
		if len(parts) > 1 {
			// Try with just the product name
			cmd2 := exec.Command("searchsploit", parts[0], "--exclude=Shellcodes")
			cmd2.Env = append(os.Environ(), "HOME=/root")
			out2, _ := cmd2.CombinedOutput()
			results = parseSearchSploitOutput(string(out2))
			if len(results) > 0 {
				product = parts[0] // update product for display
			}
		}
	}

	if len(results) == 0 {
		return tools.Result{
			Output: fmt.Sprintf(
				"[No Exploit-DB matches] No publicly known exploits found for '%s'.\n\n"+
					"Suggestions:\n"+
					"- Try a broader product name (e.g., 'Apache' instead of 'Apache HTTP Server 2.4.49')\n"+
					"- The product may not have publicly disclosed exploits in Exploit-DB\n"+
					"- Check CVE databases manually: https://nvd.nist.gov/vuln/search\n"+
					"- Consider testing for generic vulnerability classes (SQLi, XSS, CSRF, etc.) instead",
				product,
			),
		}, nil
	}

	// Format results
	formatted := formatResults(product, results)

	if _ = err; err != nil && !strings.Contains(strings.ToLower(output), "no results") {
		// searchsploit had a real error — prepend a warning
		formatted = "[Warning: searchsploit may have encountered issues]\n" + formatted
	}

	return tools.Result{Output: truncate(formatted)}, nil
}

// parseSearchSploitOutput parses the tabular searchsploit output.
// Expected format:
//
//	------------------------------------------------------------------------------ ---------------------------------
//	 Exploit Title                                                                |  Path
//	------------------------------------------------------------------------------ ---------------------------------
//	Apache 2.4.49 - Path Traversal & Remote Code Execution                         | exploits/multiple/webapps/50383.py
func parseSearchSploitOutput(output string) []exploitEntry {
	lines := strings.Split(output, "\n")
	var results []exploitEntry
	seen := make(map[string]bool)

	for _, line := range lines {
		// Only process lines containing " | " (separator between title and path)
		if !strings.Contains(line, " | ") {
			continue
		}

		// Skip header/separator lines
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "---") || strings.HasPrefix(trimmed, "===") {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "exploit title") || strings.Contains(lower, "shellcodes") {
			continue
		}

		parts := strings.SplitN(line, " | ", 2)
		if len(parts) != 2 {
			continue
		}

		title := strings.TrimSpace(parts[0])
		path := strings.TrimSpace(parts[1])

		if title == "" || path == "" {
			continue
		}

		// Deduplicate
		key := title + "|" + path
		if seen[key] {
			continue
		}
		seen[key] = true

		// Extract CVE from title
		cve := ""
		if match := cvePattern.FindString(title); match != "" {
			cve = strings.ToUpper(match)
		}

		results = append(results, exploitEntry{
			Title: title,
			Path:  path,
			CVE:   cve,
		})

		if len(results) >= maxExploits {
			break
		}
	}

	// Sort: entries with CVE IDs first, then alphabetically
	sort.Slice(results, func(i, j int) bool {
		if results[i].CVE != "" && results[j].CVE == "" {
			return true
		}
		if results[i].CVE == "" && results[j].CVE != "" {
			return false
		}
		return results[i].Title < results[j].Title
	})

	return results
}

// formatResults formats exploit entries into a readable report.
func formatResults(product string, results []exploitEntry) string {
	var b strings.Builder

	fmt.Fprintf(&b, "╔══════════════════════════════════════════════════════════════════╗\n")
	fmt.Fprintf(&b, "║  Exploit-DB Results for: %-40s ║\n", truncateTo(product, 40))
	fmt.Fprintf(&b, "║  Found %d exploit(s). All require manual review.                  ║\n", len(results))
	fmt.Fprintf(&b, "╚══════════════════════════════════════════════════════════════════╝\n\n")

	for i, entry := range results {
		fmt.Fprintf(&b, "─── Result #%d ", i+1)
		if entry.CVE != "" {
			fmt.Fprintf(&b, "[%s] ", entry.CVE)
		}
		fmt.Fprintf(&b, "───\n")
		fmt.Fprintf(&b, "  Title   : %s\n", entry.Title)
		fmt.Fprintf(&b, "  Exploit : %s\n", entry.Path)

		// Full filesystem path
		fullPath := "/usr/share/exploitdb/" + entry.Path
		fmt.Fprintf(&b, "  Location: %s\n", fullPath)

		// Try to read first lines for type/summary info
		if info := readExploitHeader(fullPath); info != "" {
			fmt.Fprintf(&b, "  Info    : %s\n", info)
		}

		fmt.Fprintf(&b, "  Action  : cat %s   # review before considering execution\n", fullPath)

		if i < len(results)-1 {
			fmt.Fprintf(&b, "\n")
		}
	}

	// Manual testing guidance
	fmt.Fprintf(&b, "\n─── Manual Testing Guidance ───\n")
	fmt.Fprintf(&b, "1. REVIEW: Read the exploit source code carefully before any execution.\n")
	fmt.Fprintf(&b, "   cat /usr/share/exploitdb/<path>\n\n")
	fmt.Fprintf(&b, "2. VERIFY: Check if the vulnerability is actually present on the target.\n")
	fmt.Fprintf(&b, "   - Compare exact version numbers\n")
	fmt.Fprintf(&b, "   - Check for patches/workarounds that may have been applied\n")
	fmt.Fprintf(&b, "   - Confirm the exploitation prerequisites are met\n\n")
	fmt.Fprintf(&b, "3. TEST SAFELY:\n")
	fmt.Fprintf(&b, "   - Use read-only checks first (version detection, banner grabbing)\n")
	fmt.Fprintf(&b, "   - Test in a non-destructive manner\n")
	fmt.Fprintf(&b, "   - Document all actions and results\n\n")
	fmt.Fprintf(&b, "4. UPDATE DB: Keep exploit database current.\n")
	fmt.Fprintf(&b, "   searchsploit -u\n\n")
	fmt.Fprintf(&b, "⚠ REMINDER: This tool only returns INFORMATION. All exploit execution\n")
	fmt.Fprintf(&b, "  must be manually reviewed and explicitly authorized before running.\n")

	return b.String()
}

// readExploitHeader reads the first few lines of an exploit file to
// extract metadata (shebang, author, description comments).
func readExploitHeader(fullPath string) string {
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return ""
	}

	content := string(data)
	lines := strings.Split(content, "\n")
	var headerLines []string

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if len(headerLines) > 0 {
				break // stop after first blank line following content
			}
			continue
		}

		// Collect shebang, comments, and important metadata
		if strings.HasPrefix(trimmed, "#!") || strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") ||
			strings.HasPrefix(trimmed, "'''") || strings.HasPrefix(trimmed, "\"\"\"") ||
			strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, "<!--") {
			headerLines = append(headerLines, cleanedHeaderLine(trimmed))
		} else if len(headerLines) == 0 {
			// First non-comment line might be an import or variable — include it
			headerLines = append(headerLines, cleanedHeaderLine(trimmed))
			break
		} else {
			break
		}

		if len(headerLines) >= 8 {
			break
		}
	}

	if len(headerLines) == 0 {
		return ""
	}

	result := strings.Join(headerLines, " | ")
	if len(result) > 200 {
		result = result[:200] + "..."
	}
	return result
}

// cleanedHeaderLine removes comment prefixes for cleaner display.
func cleanedHeaderLine(line string) string {
	for _, prefix := range []string{"#!/", "#!/usr/bin/env ", "# ", "#", "// ", "/* ", "''' ", "\"\"\" ", "-- "} {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(line[len(prefix):])
		}
	}
	return strings.TrimSpace(line)
}

// truncateTo truncates a string to maxLen characters.
func truncateTo(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// truncate limits output to maxOutputLen characters.
func truncate(s string) string {
	if len(s) > maxOutputLen {
		half := maxOutputLen / 2
		return s[:half] + "\n\n... [TRUNCATED] ...\n\n" + s[len(s)-half:]
	}
	return s
}
