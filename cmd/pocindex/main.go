package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	pocindex "github.com/profxadke/go-index-pocs"
)

const (
	defaultThreshold = 200
	defaultChunkSize = 100
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func main() {
	var cveFlags stringSliceFlag
	var filePath string
	var threshold int
	var chunkSize int
	var noSplit bool

	flag.Var(&cveFlags, "cve", "Single CVE ID (repeatable, e.g., --cve CVE-2026-0770)")
	flag.Var(&cveFlags, "c", "Shorthand for --cve")
	flag.StringVar(&filePath, "file", "", "Path to text file with CVE IDs (one per line)")
	flag.StringVar(&filePath, "f", "", "Shorthand for --file")
	flag.IntVar(&threshold, "threshold", defaultThreshold, "Line count above which file input spawns parallel sub-processes")
	flag.IntVar(&chunkSize, "chunk-size", defaultChunkSize, "CVE IDs per sub-process chunk")
	flag.BoolVar(&noSplit, "no-split", false, "Internal flag to disable further sub-process splitting")
	flag.Parse()

	var cveIDs []string
	cveIDs = append(cveIDs, cveFlags...)

	fromFile := false
	if filePath != "" {
		fromFile = true
		loaded, err := loadCVEsFromFile(filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading file: %v\n", err)
			os.Exit(1)
		}
		cveIDs = append(cveIDs, loaded...)
	}

	if len(cveIDs) == 0 {
		fmt.Fprintln(os.Stderr, "Error: Provide at least one --cve ID or --file input.")
		os.Exit(1)
	}

	var results []pocindex.Result
	if fromFile && !noSplit && len(cveIDs) > threshold {
		var err error
		results, err = runParallelSubprocesses(cveIDs, chunkSize)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Sub-process error: %v\n", err)
			os.Exit(1)
		}
	} else {
		client := pocindex.NewClient()
		results = client.FetchBatch(context.Background(), cveIDs)
	}

	out, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "JSON encoding error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}

func loadCVEsFromFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var ids []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ids = append(ids, line)
	}
	return ids, scanner.Err()
}

type chunkOutput struct {
	index   int
	results []pocindex.Result
	err     error
}

func runParallelSubprocesses(cveIDs []string, chunkSize int) ([]pocindex.Result, error) {
	if chunkSize <= 0 {
		chunkSize = defaultChunkSize
	}

	tmpDir, err := os.MkdirTemp("", "cve_chunks_*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	exePath, err := os.Executable()
	if err != nil {
		exePath = os.Args[0]
	}

	var chunks [][]string
	for i := 0; i < len(cveIDs); i += chunkSize {
		end := i + chunkSize
		if end > len(cveIDs) {
			end = len(cveIDs)
		}
		chunks = append(chunks, cveIDs[i:end])
	}

	outCh := make(chan chunkOutput, len(chunks))
	var wg sync.WaitGroup

	for idx, chunk := range chunks {
		chunkFile := filepath.Join(tmpDir, fmt.Sprintf("chunk_%d.txt", idx))
		content := strings.Join(chunk, "\n") + "\n"
		if err := os.WriteFile(chunkFile, []byte(content), 0o600); err != nil {
			return nil, err
		}

		wg.Add(1)
		go func(i int, path string) {
			defer wg.Done()

			cmd := exec.Command(exePath, "--file", path, "--no-split")
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			if err := cmd.Run(); err != nil {
				outCh <- chunkOutput{
					index: i,
					err:   fmt.Errorf("chunk %d failed: %w (%s)", i, err, strings.TrimSpace(stderr.String())),
				}
				return
			}

			var parsed []pocindex.Result
			if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
				outCh <- chunkOutput{
					index: i,
					err:   fmt.Errorf("chunk %d invalid JSON: %w", i, err),
				}
				return
			}

			outCh <- chunkOutput{index: i, results: parsed}
		}(idx, chunkFile)
	}

	wg.Wait()
	close(outCh)

	ordered := make([][]pocindex.Result, len(chunks))
	for item := range outCh {
		if item.err != nil {
			return nil, item.err
		}
		ordered[item.index] = item.results
	}

	var merged []pocindex.Result
	for _, r := range ordered {
		merged = append(merged, r...)
	}
	return merged, nil
}
