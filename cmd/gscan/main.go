package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"

	"gscan/internal/fingerprint"
	"gscan/internal/scanner"
)

func main() {
	var (
		target  = flag.String("u", "", "single target URL (e.g. https://example.com)")
		file    = flag.String("f", "", "file containing target URLs, one per line")
		workers = flag.Int("c", 5, "concurrent workers")
		timeout = flag.Int("timeout", 8, "request timeout in seconds")
		fingerY = flag.String("fy", "config/finger.yaml", "fingerprint yaml path")
	)
	flag.Parse()

	targets, err := buildTargets(*target, *file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "input error: %v\n", err)
		os.Exit(1)
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "no targets provided, use -u or -f")
		os.Exit(1)
	}

	fps, err := fingerprint.Load(*fingerY)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load fingerprint failed: %v\n", err)
		os.Exit(1)
	}

	engine := scanner.NewEngine(fps, *timeout)
	jobs := make(chan string)
	results := make(chan scanner.Result)

	var wg sync.WaitGroup
	for i := 0; i < max(1, *workers); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				results <- engine.Scan(t)
			}
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	go func() {
		for _, t := range targets {
			jobs <- t
		}
		close(jobs)
	}()

	for res := range results {
		printResult(res)
	}
}

func buildTargets(single, file string) ([]string, error) {
	if single == "" && file == "" {
		return nil, nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
			v = "http://" + v
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if single != "" {
		add(single)
	}
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			add(s.Text())
		}
		if err := s.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func printResult(res scanner.Result) {
	if res.Error != nil {
		fmt.Printf("[-] %s error=%v\n", res.Target, res.Error)
		return
	}
	fmt.Printf("[+] %s status=%d title=%q server=%q tech=%v\n", res.Target, res.StatusCode, res.Title, res.Server, res.Technologies)
}
