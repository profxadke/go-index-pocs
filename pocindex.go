package pocindex

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gomarkdown/markdown/ast"
	"github.com/gomarkdown/markdown/parser"
)

const (
	DefaultBaseURL       = "https://raw.githubusercontent.com/0xMarcio/pocindex/refs/heads/main/cves/"
	DefaultConcurrency   = 20
	DefaultRequestTimeout = 15 * time.Second
)

// Result holds either parsed Markdown data or an error for a single CVE ID.
type Result struct {
	CVEID string         `json:"cve_id"`
	Data  map[string]any `json:"data,omitempty"`
	Error string         `json:"error,omitempty"`
}

// Client fetches and parses CVE Markdown documents from pocindex.
type Client struct {
	BaseURL     string
	HTTPClient  *http.Client
	Concurrency int
}

// NewClient returns a Client configured with sensible defaults.
func NewClient() *Client {
	return &Client{
		BaseURL: DefaultBaseURL,
		HTTPClient: &http.Client{
			Timeout: DefaultRequestTimeout,
		},
		Concurrency: DefaultConcurrency,
	}
}

// ValidateCVEID validates and normalizes a CVE ID (e.g., "cve-2026-0770" -> "CVE-2026-0770").
func ValidateCVEID(raw string) (string, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(raw))
	parts := strings.Split(cleaned, "-")
	if len(parts) != 3 || parts[0] != "CVE" {
		return "", fmt.Errorf("invalid CVE ID queried: %q", raw)
	}

	year, err := strconv.Atoi(parts[1])
	if err != nil || parts[2] == "" || !isAllDigits(parts[2]) {
		return "", fmt.Errorf("invalid CVE ID queried: %q", raw)
	}

	currentYear := time.Now().Year()
	if year < 1999 || year > currentYear {
		return "", fmt.Errorf("invalid CVE year in ID: %q", raw)
	}

	return cleaned, nil
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// FetchAndParse fetches a single CVE Markdown file and converts it into a map.
func (c *Client) FetchAndParse(ctx context.Context, rawID string) (map[string]any, error) {
	validID, err := ValidateCVEID(rawID)
	if err != nil {
		return nil, err
	}

	year := strings.Split(validID, "-")[1]
	base := strings.TrimRight(c.BaseURL, "/")
	url := fmt.Sprintf("%s/%s/%s.md", base, year, validID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultRequestTimeout}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, validID)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	return MarkdownToMap(string(body)), nil
}

// FetchBatch concurrently fetches and parses multiple CVE IDs, preserving order.
func (c *Client) FetchBatch(ctx context.Context, cveIDs []string) []Result {
	results := make([]Result, len(cveIDs))
	workers := c.Concurrency
	if workers <= 0 {
		workers = DefaultConcurrency
	}

	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for i, id := range cveIDs {
		wg.Add(1)
		go func(idx int, cveID string) {
			defer wg.Done()

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[idx] = Result{
					CVEID: strings.TrimSpace(cveID),
					Error: ctx.Err().Error(),
				}
				return
			}
			defer func() { <-sem }()

			data, err := c.FetchAndParse(ctx, cveID)
			if err != nil {
				results[idx] = Result{
					CVEID: strings.TrimSpace(cveID),
					Error: err.Error(),
				}
				return
			}

			results[idx] = Result{
				CVEID: strings.ToUpper(strings.TrimSpace(cveID)),
				Data:  data,
			}
		}(i, id)
	}

	wg.Wait()
	return results
}

// MarkdownToMap converts heading-based Markdown sections and list items into a nested map.
func MarkdownToMap(md string) map[string]any {
	extensions := parser.CommonExtensions | parser.AutoHeadingIDs
	p := parser.NewWithExtensions(extensions)
	doc := p.Parse([]byte(md))

	root := make(map[string]any)
	var currentHeading string
	var currentLines []string
	var currentList []string

	flush := func() {
		if currentHeading == "" {
			return
		}
		if len(currentList) > 0 {
			root[currentHeading] = append([]string(nil), currentList...)
			currentList = nil
			currentLines = nil
			return
		}
		text := strings.TrimSpace(strings.Join(currentLines, "\n"))
		if text != "" {
			root[currentHeading] = text
		}
		currentLines = nil
	}

	ast.WalkFunc(doc, func(node ast.Node, entering bool) ast.WalkStatus {
		if !entering {
			return ast.GoToNext
		}

		switch n := node.(type) {
		case *ast.Heading:
			flush()
			currentHeading = strings.TrimSpace(extractText(n))
		case *ast.Paragraph:
			if currentHeading != "" {
				txt := strings.TrimSpace(extractText(n))
				if txt != "" {
					currentLines = append(currentLines, txt)
				}
			}
		case *ast.ListItem:
			if currentHeading != "" {
				txt := strings.TrimSpace(extractText(n))
				if txt != "" {
					currentList = append(currentList, txt)
				}
			}
		}
		return ast.GoToNext
	})

	flush()
	return root
}

func extractText(node ast.Node) string {
	var b strings.Builder
	ast.WalkFunc(node, func(n ast.Node, entering bool) ast.WalkStatus {
		if entering {
			if leaf, ok := n.(*ast.Text); ok {
				b.Write(leaf.Literal)
			}
		}
		return ast.GoToNext
	})
	return b.String()
}
