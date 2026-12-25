package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ANSI Color Codes
const (
	ColorReset  = "\033[0m"
	ColorRed    = "\033[31m"
	ColorGreen  = "\033[32m"
	ColorYellow = "\033[33m"
	ColorBlue   = "\033[34m"
	ColorCyan   = "\033[36m"
)

const (
	CurrentVersion     = "v0.5-beta"
	RepoAPI            = "https://api.github.com/repos/ETH-GodEx/ShadowReaper/releases/latest"
	UserAgent          = "ShadowReaper/" + CurrentVersion
	DefaultMatchCodes  = "200,204,301,302,307,401,403,500"
	DefaultConcurrency = 50
)

// Global state to track execution phase for exit messages
var scanMode = "input"

// Config holds our run settings
type Config struct {
	Target         string
	Wordlist       string
	Concurrency    int
	Mode           string
	Timeout        int
	Method         string
	Data           string
	Headers        []string
	FollowRedirect bool
	MatchCodes     map[int]struct{}
	FilterCodes    map[int]struct{}
	FilterSize     map[int64]struct{}
	ErrorLog       string
	OutputFile     string
}

// Result holds the outcome of a scan
type Result struct {
	Keyword  string
	Input    string
	Status   int
	Size     int64
	Location string
	Duration time.Duration
}

// GitHubRelease structure for parsing API response
type GitHubRelease struct {
	TagName string `json:"tag_name"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
}

// Custom flag to support multiple headers (-H "A: B" -H "C: D")
type stringSlice []string

func (s *stringSlice) String() string { return fmt.Sprintf("%v", *s) }
func (s *stringSlice) Set(value string) error {
	*s = append(*s, value)
	return nil
}

// --- Entry Point ---

func main() {
	// Global Signal Handler (Handles Windows & non-raw mode phases)
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-c
		handleExit()
		os.Exit(0)
	}()

	if !isRoot() {
		fmt.Println(ColorRed + "\n[!] WARNING: You are not running as root (sudo)." + ColorReset)
		fmt.Println(ColorYellow + "[!] Some features (e.g., wordlist installation to system paths) will not function properly." + ColorReset)
		fmt.Println(ColorYellow + "[!] Please run with: sudo go run main.go (or sudo ./shadowreaper)\n" + ColorReset)
	}

	// If no arguments provided, switch to interactive mode
	if len(os.Args) == 1 {
		runScan(interactiveWizard())
		return
	}

	// 1. Setup Flags for CLI Mode
	var headers stringSlice
	target := flag.String("u", "", "Target URL (http) or Domain (dns). Use 'FUZZ' keyword.")
	wordlist := flag.String("w", "", "Path to wordlist")
	threads := flag.Int("t", 40, "Number of concurrent threads")
	mode := flag.String("m", "http", "Mode: 'http' (default) or 'dns'")
	timeout := flag.Int("to", 10, "Timeout in seconds")
	method := flag.String("X", "GET", "HTTP method to use")
	data := flag.String("d", "", "POST data")
	flag.Var(&headers, "H", "Header 'Name: Value', separated by colon")
	redirect := flag.Bool("r", false, "Follow redirects (default: false)")
	mc := flag.String("mc", DefaultMatchCodes, "Match HTTP status codes")
	fc := flag.String("fc", "", "Filter HTTP status codes")
	fs := flag.String("fs", "", "Filter HTTP response size")
	outputFile := flag.String("o", "", "Path to write scan output file (e.g. results.txt)")
	errorLog := flag.String("O", "", "Path to write error log file (e.g. errors.log)")
	settings := flag.Bool("settings", false, "Open the interactive settings menu to browse and save default wordlist paths and status-code filters, then exit")
	settingsShort := flag.Bool("s", false, "Shorthand for -settings")

	flag.Parse()

	if *settings || *settingsShort {
		runSettingsMenu()
		return
	}

	if *target == "" || *wordlist == "" {
		fmt.Println("Usage: go run main.go -u <target> -w <wordlist> [options]")
		return
	}

	config := Config{
		Target:         normalizeTarget(*target, *mode),
		Wordlist:       *wordlist,
		Concurrency:    *threads,
		Mode:           *mode,
		Timeout:        *timeout,
		Method:         *method,
		Data:           *data,
		Headers:        headers,
		FollowRedirect: *redirect,
		MatchCodes:     parseSet[int](*mc),
		FilterCodes:    cliFilterCodes(*fc),
		FilterSize:     parseSet[int64](*fs),
		ErrorLog:       cliErrorLog(*errorLog),
		OutputFile:     cliOutputFile(*outputFile),
	}

	runScan(config)
}

func cliOutputFile(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return loadPathConfig().OutputFile
}

func cliErrorLog(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return loadPathConfig().ErrorLog
}

// cliFilterCodes returns the explicit -fc value if the user passed one,
// otherwise falls back to whatever default filter codes were saved via
// -settings, so the settings menu's filters apply automatically to CLI runs
// too unless overridden.
func cliFilterCodes(flagValue string) map[int]struct{} {
	if flagValue != "" {
		return parseSet[int](flagValue)
	}
	return filterCodesToSet(loadPathConfig().FilterCodes)
}

// filterCodesToSet converts a saved slice of status codes into the lookup
// set Config expects.
func filterCodesToSet(codes []int) map[int]struct{} {
	m := make(map[int]struct{}, len(codes))
	for _, c := range codes {
		m[c] = struct{}{}
	}
	return m
}

// isIPOrLocalhost checks if the given target is an IP address or localhost.
func isIPOrLocalhost(target string) bool {
	clean := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	host := strings.SplitN(clean, "/", 2)[0]
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" || host == "127.0.0.1" || host == "::1" || net.ParseIP(host) != nil {
		return true
	}
	return false
}

// normalizeTarget applies the scheme/host cleanup rules shared by CLI and
// interactive modes: HTTP targets get an http:// or https:// prefix if missing
// (defaulting to http:// for IP addresses and localhost, and https:// for domains),
// DNS targets get protocols, trailing slashes and "www." stripped.
func normalizeTarget(target, mode string) string {
	if mode == "dns" {
		target = strings.TrimPrefix(target, "http://")
		target = strings.TrimPrefix(target, "https://")
		target = strings.TrimRight(target, "/")
		target = strings.TrimPrefix(target, "www.")
		return target
	}
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		if isIPOrLocalhost(target) {
			target = "http://" + target
		} else {
			target = "https://" + target
		}
	}
	return target
}

// --- Interactive Wizard ---

func interactiveWizard() Config {
	scanMode = "input"

	fmt.Print(ColorRed)
	fmt.Println(`
   _____ __              __                ____                              
  / ___// /_  ____ _____/ /___ _      __  / __ \___  ____  ____  ___  _____
  \__ \/ __ \/ __ '/ __  / __ \ | /| / / / /_/ / _ \/ __ \/ __ \/ _ \/ ___/
 ___/ / / / / /_/ / /_/ / /_/ / |/ |/ / / _, _/  __/ /_/ / /_/ /  __/ /    
/____/_/ /_/\__,_/\__,_/\____/|__/|__/ /_/ |_|\___/\__,_/ .___/\___/_/     
                                                       /_/                 
	`)
	fmt.Printf("   ShadowReaper %s\n", CurrentVersion)
	fmt.Println("   Author: ETH-GodEx")
	fmt.Println("   GitHub: https://github.com/ETH-GodEx")
	fmt.Print(ColorReset)
	fmt.Printf(ColorCyan+"   Tip: configure default wordlist paths & status-code filters with -settings (e.g. \"go run new.go -settings\" or \"./%s -settings\")\n"+ColorReset, filepath.Base(os.Args[0]))
	fmt.Println("========================================")

	checkForUpdates()

	// 1. Get Target
	var target string
	for {
		target = strings.TrimSpace(readInput("\n"+ColorGreen+"[+] Enter Target (e.g., http://site.com/FUZZ or domain.com): "+ColorReset, false))
		if target == "" {
			fmt.Println(ColorRed + "[!] Target cannot be empty." + ColorReset)
			continue
		}
		if !isValidInput(target) {
			fmt.Println(ColorRed + "[!] Warning: The input does not look like a valid domain, IP address or URL." + ColorReset)
			choice := strings.ToLower(strings.TrimSpace(readInput(ColorYellow+"[?] Do you want to re-enter? (Y/n): "+ColorReset, false)))
			if choice == "y" || choice == "yes" || choice == "" {
				continue
			}
		}
		break
	}

	scanMode = "mode"

	// 2. Mode Detection & Selection
	mode := detectOrAskMode(target)

	// 3. Auto-correct scheme/target based on mode
	cleaned := normalizeTarget(target, mode)
	if cleaned != target {
		if mode == "http" {
			scheme := "https://"
			if strings.HasPrefix(cleaned, "http://") {
				scheme = "http://"
			}
			fmt.Printf(ColorYellow+"[i] Auto-prefixed target with %s -> %s\n"+ColorReset, scheme, cleaned)
		}
	}
	target = cleaned
	if mode == "dns" && !strings.Contains(target, "FUZZ") {
		target = "FUZZ." + target
		fmt.Printf(ColorYellow+"[i] Auto-formatted target for Subdomain Fuzzing -> %s\n"+ColorReset, target)
	} else if mode == "http" && !strings.Contains(target, "FUZZ") {
		target = strings.TrimRight(target, "/") + "/FUZZ"
		fmt.Printf(ColorYellow+"[i] Auto-formatted target for Directory Fuzzing -> %s\n"+ColorReset, target)
	}

	// 4. Wordlist Logic
	wordlist := handleWordlistSelection(mode)

	// 5. Get Speed/Strength
	concurrency := askConcurrency()

	fmt.Println("\n" + ColorGreen + "[+] Configuration Ready." + ColorReset)
	return Config{
		Target:      target,
		Wordlist:    wordlist,
		Concurrency: concurrency,
		Mode:        mode,
		Timeout:     5,
		Method:      "GET",
		MatchCodes:  parseSet[int](DefaultMatchCodes),
		FilterCodes: filterCodesToSet(loadPathConfig().FilterCodes),
		FilterSize:  make(map[int64]struct{}),
		ErrorLog:    loadPathConfig().ErrorLog,
		OutputFile:  loadPathConfig().OutputFile,
	}
}

// detectOrAskMode figures out http vs dns mode from a FUZZ keyword's
// position, or asks the user when the target is ambiguous.
func detectOrAskMode(target string) string {
	if isIPOrLocalhost(target) {
		fmt.Println(ColorYellow + "[i] Target is an IP address / localhost. Automatically selecting Directory Fuzzing (HTTP) mode." + ColorReset)
		return "http"
	}

	if !strings.Contains(target, "FUZZ") {
		fmt.Println("\n" + ColorCyan + "[+] Select Mode:" + ColorReset)
		fmt.Println("    1. Directory Fuzzing (HTTP)")
		fmt.Println("    2. Subdomain Enumeration (DNS)")
		if strings.TrimSpace(readInput(ColorGreen+"    Select [1 or 2]: "+ColorReset, false)) == "2" {
			return "dns"
		}
		return "http"
	}

	analyzeTarget := target
	if idx := strings.Index(analyzeTarget, "://"); idx != -1 {
		analyzeTarget = analyzeTarget[idx+3:]
	}
	slashIndex := strings.Index(analyzeTarget, "/")
	fuzzIndex := strings.Index(analyzeTarget, "FUZZ")

	if slashIndex != -1 && fuzzIndex > slashIndex {
		fmt.Println(ColorYellow + "[i] 'FUZZ' keyword detected in path. Automatically selecting Directory Fuzzing (HTTP) mode." + ColorReset)
		return "http"
	}
	fmt.Println(ColorYellow + "[i] 'FUZZ' keyword detected in subdomain. Automatically selecting Subdomain Enumeration (DNS) mode." + ColorReset)
	return "dns"
}

func askConcurrency() int {
	fmt.Println("\n" + ColorCyan + "[+] Select Fuzzing Strength:" + ColorReset)
	fmt.Println("    1. Low      (10  Threads - Stealthy)")
	fmt.Println("    2. Medium   (50  Threads - Standard)")
	fmt.Println("    3. High     (200 Threads - Fast)")
	fmt.Println("    4. Insane   (500 Threads - Aggressive)")
	switch strings.TrimSpace(readInput(ColorGreen+"    Select [1-4] (Default: Medium): "+ColorReset, false)) {
	case "1":
		return 10
	case "3":
		return 200
	case "4":
		return 500
	default:
		return DefaultConcurrency
	}
}

// --- Update Checker ---

func checkForUpdates() {
	client := &http.Client{Timeout: 2 * time.Second}
	req, err := http.NewRequest("GET", RepoAPI, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "ShadowReaper-Updater")

	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		return
	}
	defer resp.Body.Close()

	var release GitHubRelease
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return
	}

	if release.TagName != "" && release.TagName != CurrentVersion {
		fmt.Printf("\n%s[!] New version available: %s%s\n", ColorGreen, release.TagName, ColorReset)
		fmt.Printf("%s[i] Release Notes:%s\n%s\n", ColorCyan, ColorReset, release.Body)

		choice := strings.ToLower(strings.TrimSpace(readInput(ColorYellow+"[?] Do you want to update? (y/N): "+ColorReset, false)))
		if choice == "y" || choice == "yes" {
			fmt.Printf("%s\n[+] Please download the latest version from:\n%s%s\n\n", ColorGreen, release.HTMLURL, ColorReset)
			time.Sleep(2 * time.Second)
		}
	}
}

func handleWordlistSelection(mode string) string {
	cfg := loadPathConfig()

	source, ok := selectFrom([]string{"SecLists (Presets)", "Custom Path (browse or type)"})
	if !ok || source != "SecLists (Presets)" {
		return promptCustomPath()
	}

	// Config override takes priority over auto-detected install locations.
	finalPath := cfg.SeclistsPath
	if finalPath == "" {
		candidates := []string{
			"/usr/share/wordlists/seclists",
			"/usr/share/wordlists/SecLists",
			"./seclists",
		}
		for _, p := range candidates {
			if _, err := os.Stat(p); err == nil {
				finalPath = p
				break
			}
		}
	}

	if finalPath == "" {
		fmt.Printf("\n" + ColorYellow + "[!] SecLists not found in system or local directory.\n" + ColorReset)
		ans := strings.ToLower(strings.TrimSpace(readInput(ColorGreen+"[?]   from GitHub to /usr/share/wordlists/seclists? (requires sudo) (y/n): "+ColorReset, false)))
		if ans != "y" && ans != "yes" {
			return promptCustomPath()
		}

		fmt.Println(ColorCyan + "[*] Cloning SecLists... (This might take a while)" + ColorReset)
		cmd := exec.Command("git", "clone", "https://github.com/danielmiessler/SecLists", "/usr/share/wordlists/seclists")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Printf(ColorRed+"[!] Error installing: %v. Try running with sudo or choose Custom Path.\n"+ColorReset, err)
			return promptCustomPath()
		}
		finalPath = "/usr/share/wordlists/seclists"
	}

	if mode == "dns" {
		fast := firstNonEmpty(cfg.DNSSmall, findExist(finalPath, "Discovery/DNS/subdomains-top1million-5000.txt"))
		better := firstNonEmpty(cfg.DNSMedium, findExist(finalPath, "Discovery/DNS/subdomains-top1million-20000.txt"))
		deep := firstNonEmpty(cfg.DNSLarge, findExist(finalPath, "Discovery/DNS/subdomains-top1million-110000.txt"))

		sizeChoice, ok := selectFrom([]string{
			"Fast subdomains      (" + filepath.Base(fast) + ")",
			"Better subdomains    (" + filepath.Base(better) + ")",
			"Deep subdomains      (" + filepath.Base(deep) + ")",
			"Custom Path (browse or type)",
		})
		if !ok {
			return promptCustomPath()
		}
		switch {
		case strings.HasPrefix(sizeChoice, "Fast"):
			return verifyPath(fast)
		case strings.HasPrefix(sizeChoice, "Better"):
			return verifyPath(better)
		case strings.HasPrefix(sizeChoice, "Deep"):
			return verifyPath(deep)
		default:
			return promptCustomPath()
		}
	}

	// HTTP directory wordlists
	fast := firstNonEmpty(cfg.HTTPSmall, findExist(finalPath, "Discovery/Web-Content/common.txt"))
	good := firstNonEmpty(cfg.HTTPMedium, findExist(finalPath, "Discovery/Web-Content/raft-medium-directories.txt"))
	deep := firstNonEmpty(cfg.HTTPLarge, findExist(finalPath, "Discovery/Web-Content/raft-large-directories.txt"))
	traditional := firstNonEmpty(cfg.HTTPTraditional, findExist(finalPath,
		"Discovery/Web-Content/directory-list-2.3-medium.txt",
		"Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt"))

	sizeChoice, ok := selectFrom([]string{
		"Fast directories     (" + filepath.Base(fast) + ")",
		"Good coverage        (" + filepath.Base(good) + ")",
		"Deep scan            (" + filepath.Base(deep) + ")",
		"Traditional/general  (" + filepath.Base(traditional) + ")",
		"Custom Path (browse or type)",
	})
	if !ok {
		return promptCustomPath()
	}
	switch {
	case strings.HasPrefix(sizeChoice, "Fast"):
		return verifyPath(fast)
	case strings.HasPrefix(sizeChoice, "Good"):
		return verifyPath(good)
	case strings.HasPrefix(sizeChoice, "Deep"):
		return verifyPath(deep)
	case strings.HasPrefix(sizeChoice, "Traditional"):
		return verifyPath(traditional)
	default:
		return promptCustomPath()
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func findExist(base string, candidates ...string) string {
	for _, c := range candidates {
		path := filepath.Join(base, c)
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return filepath.Join(base, candidates[0])
}

func verifyPath(path string) string {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		fmt.Printf(ColorRed+"[!] Preset file not found: %s\n"+ColorReset, path)
		return promptCustomPath()
	}
	return path
}

func promptCustomPath() string {
	fmt.Println("\n" + ColorCyan + "[!] Browse for the wordlist file:" + ColorReset)
	if path, ok := browsePath(defaultBrowseStart(), false); ok {
		return path
	}
	fmt.Println(ColorYellow + "[i] Browser cancelled — type the path manually (Tab still autocompletes):" + ColorReset)
	return strings.TrimSpace(readInput(ColorGreen+"    > "+ColorReset, true))
}

// defaultBrowseStart picks a sensible starting directory for the file
// browser — the usual wordlist home if it exists, otherwise root.
func defaultBrowseStart() string {
	if _, err := os.Stat("/usr/share/wordlists"); err == nil {
		return "/usr/share/wordlists"
	}
	return "/"
}

// --- Core Logic ---

func runScan(config Config) {
	scanMode = config.Mode
	if scanMode != "dns" {
		scanMode = "http"
	}

	if info, err := os.Stat(config.Wordlist); err != nil {
		fmt.Printf(ColorRed+"[!] Cannot access wordlist %s: %v\n"+ColorReset, config.Wordlist, err)
		return
	} else if info.IsDir() {
		fmt.Printf(ColorRed+"[!] %s is a directory, not a wordlist file — pick a file inside it.\n"+ColorReset, config.Wordlist)
		return
	} else if info.Size() == 0 {
		fmt.Printf(ColorRed+"[!] Wordlist %s is empty.\n"+ColorReset, config.Wordlist)
		return
	}

	fmt.Println(ColorBlue + "[*] Counting lines in wordlist..." + ColorReset)
	totalWords := countLines(config.Wordlist)

	jobs := make(chan string, config.Concurrency*2)
	results := make(chan Result, config.Concurrency*2)
	var currentOps, errorOps uint64
	var wg sync.WaitGroup

	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns = config.Concurrency
	t.MaxConnsPerHost = config.Concurrency
	t.MaxIdleConnsPerHost = config.Concurrency
	t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	client := &http.Client{
		Timeout:   time.Duration(config.Timeout) * time.Second,
		Transport: t,
	}
	if !config.FollowRedirect {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	if config.Mode == "http" {
		verifyAndCalibrateTarget(client, &config)
	}

	printScanBanner(config)

	fmt.Printf("\n%-32s %-12s %-10s %-8s %s\n", "TARGET", "LENGTH", "TIME", "STATUS", "NOTES")
	fmt.Println(strings.Repeat("-", 80))

	dnsResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: time.Duration(config.Timeout) * time.Second}
			return d.DialContext(ctx, network, address)
		},
	}

	startTime := time.Now()

	// 0. File loggers
	var outWriter *bufio.Writer
	var outFile *os.File
	if config.OutputFile != "" {
		if err := os.MkdirAll(filepath.Dir(config.OutputFile), 0o755); err == nil || filepath.Dir(config.OutputFile) == "." {
			f, err := os.OpenFile(config.OutputFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				fmt.Printf(ColorRed+"[!] Cannot open output file %s: %v\n"+ColorReset, config.OutputFile, err)
			} else {
				outFile = f
				outWriter = bufio.NewWriter(f)
				writeOutputFileHeader(outWriter, config)
			}
		}
	}

	var errChan chan string
	var errWg sync.WaitGroup
	if config.ErrorLog != "" {
		if err := os.MkdirAll(filepath.Dir(config.ErrorLog), 0o755); err == nil || filepath.Dir(config.ErrorLog) == "." {
			f, err := os.OpenFile(config.ErrorLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				fmt.Printf(ColorRed+"[!] Cannot open error log file %s: %v\n"+ColorReset, config.ErrorLog, err)
			} else {
				errChan = make(chan string, config.Concurrency*2)
				errWg.Add(1)
				go func() {
					defer errWg.Done()
					defer f.Close()
					writer := bufio.NewWriter(f)
					for msg := range errChan {
						writer.WriteString(msg + "\n")
					}
					writer.Flush()
				}()
			}
		}
	}

	// 1. Progress bar monitor
	done := make(chan bool)
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				printProgress(atomic.LoadUint64(&currentOps), totalWords, atomic.LoadUint64(&errorOps), startTime)
				fmt.Println()
				return
			case <-ticker.C:
				printProgress(atomic.LoadUint64(&currentOps), totalWords, atomic.LoadUint64(&errorOps), startTime)
			}
		}
	}()

	// 2. Result processor
	var outputWg sync.WaitGroup
	outputWg.Add(1)
	go func() {
		defer outputWg.Done()
		if outFile != nil {
			defer func() {
				writeOutputFileFooter(outWriter, atomic.LoadUint64(&currentOps), atomic.LoadUint64(&errorOps), startTime)
				outWriter.Flush()
				outFile.Close()
			}()
		}
		for res := range results {
			printResult(res, config.Mode, outWriter)
		}
	}()

	// 3. Workers
	for i := 0; i < config.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for word := range jobs {
				var success bool
				if config.Mode == "dns" {
					success = checkSubdomain(dnsResolver, client, &config, word, results, errChan)
				} else {
					success = checkHTTP(client, &config, word, results, errChan)
				}
				atomic.AddUint64(&currentOps, 1)
				if !success {
					atomic.AddUint64(&errorOps, 1)
				}
			}
		}()
	}

	// 4. Feed wordlist
	file, err := os.Open(config.Wordlist)
	if err != nil {
		fmt.Printf(ColorRed+"[!] Error opening wordlist: %v\n"+ColorReset, err)
		return
	}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		word := strings.TrimSpace(scanner.Text())
		if word == "" || strings.HasPrefix(word, "#") {
			continue
		}
		jobs <- word
	}
	if err := scanner.Err(); err != nil {
		fmt.Printf(ColorRed+"[!] Error reading wordlist: %v\n"+ColorReset, err)
	}
	file.Close()

	close(jobs)
	wg.Wait()
	close(results)
	if errChan != nil {
		close(errChan)
		errWg.Wait()
	}
	outputWg.Wait()
	done <- true

	fmt.Println("\n" + ColorGreen + "The hunt is over" + ColorReset)
}

// writeOutputFileHeader prints metadata and table headers into the output report.
func writeOutputFileHeader(w *bufio.Writer, c Config) {
	w.WriteString(fmt.Sprintf("# ShadowReaper %s Scan Report\n", CurrentVersion))
	w.WriteString(fmt.Sprintf("# Date: %s\n", time.Now().Format("2006-01-02 15:04:05")))
	w.WriteString(fmt.Sprintf("# Target: %s\n", c.Target))
	w.WriteString(fmt.Sprintf("# Mode: %s\n", c.Mode))
	w.WriteString(fmt.Sprintf("# Wordlist: %s\n", c.Wordlist))
	w.WriteString(fmt.Sprintf("# Threads: %d\n", c.Concurrency))
	w.WriteString(strings.Repeat("-", 80) + "\n")
	w.WriteString(fmt.Sprintf("%-32s %-12s %-10s %-8s %s\n", "TARGET", "LENGTH", "TIME", "STATUS", "NOTES"))
	w.WriteString(strings.Repeat("-", 80) + "\n")
}

// writeOutputFileFooter prints the completion summary at the end of the report.
func writeOutputFileFooter(w *bufio.Writer, total, errors uint64, start time.Time) {
	duration := time.Since(start)
	h := int(duration.Hours())
	m := int(duration.Minutes()) % 60
	s := int(duration.Seconds()) % 60
	w.WriteString(strings.Repeat("-", 80) + "\n")
	w.WriteString(fmt.Sprintf("# Completed in %02d:%02d:%02d | Total Requests: %d | Errors: %d\n", h, m, s, total, errors))
}

// printResult renders a single scan result as a table row.
func printResult(res Result, mode string, outWriter *bufio.Writer) {
	if mode == "http" && res.Status == 0 {
		return
	}
	fmt.Printf("\r\033[K")

	durationMs := float64(res.Duration.Microseconds()) / 1000.0

	var statusColor, note string
	switch {
	case res.Status == 0:
		statusColor, note = ColorGreen, "dns resolved"
	case res.Status >= 200 && res.Status < 300:
		statusColor, note = ColorGreen, "live"
	case res.Status >= 300 && res.Status < 400:
		statusColor, note = ColorBlue, "redirect"
		if res.Location != "" {
			note += " -> " + res.Location
		}
	case res.Status >= 400 && res.Status < 500:
		statusColor = ColorYellow
		switch res.Status {
		case 403:
			note = "forbidden"
		case 401:
			note = "unauthorized"
		case 404:
			note = "not found"
		default:
			note = "client error"
		}
	case res.Status >= 500:
		statusColor, note = ColorRed, "server error"
	default:
		statusColor, note = ColorRed, "unknown"
	}

	timeColor := ColorGreen
	if durationMs >= 1000 {
		timeColor = ColorYellow
	}
	if durationMs > 10000 {
		timeColor = ColorRed
	}

	printVal := res.Keyword
	if mode == "dns" {
		printVal = res.Input
	}

	statusStr := fmt.Sprintf("%-8d", res.Status)
	if res.Status == 0 {
		statusStr = fmt.Sprintf("%-8s", "DNS OK")
	}

	fmt.Printf("%-32s %-12d %s%-10s%s %s%s%s %s\n",
		printVal,
		res.Size,
		timeColor, fmt.Sprintf("%.0fms", durationMs), ColorReset,
		statusColor, statusStr, ColorReset,
		note)

	if outWriter != nil {
		outWriter.WriteString(fmt.Sprintf("%-32s %-12d %-10s %-8s %s\n",
			printVal,
			res.Size,
			fmt.Sprintf("%.0fms", durationMs),
			strings.TrimSpace(statusStr),
			note))
	}
}

// --- Helpers ---

func isRoot() bool {
	if runtime.GOOS == "windows" {
		return true
	}
	out, err := exec.Command("id", "-u").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "0"
}

func handleExit() {
	fmt.Print(ColorRed + "\n[!] Mission Aborted...\n" + ColorReset)
}

func countLines(filename string) uint64 {
	f, err := os.Open(filename)
	if err != nil {
		return 0
	}
	defer f.Close()

	buf := make([]byte, 32*1024)
	var count uint64
	for {
		c, err := f.Read(buf)
		count += uint64(bytes.Count(buf[:c], []byte{'\n'}))
		if err != nil {
			break
		}
	}
	return count
}

func printProgress(current, total, errors uint64, start time.Time) {
	duration := time.Since(start)
	var reqSec float64
	if s := duration.Seconds(); s > 0 {
		reqSec = float64(current) / s
	}

	h := int(duration.Hours())
	m := int(duration.Minutes()) % 60
	s := int(duration.Seconds()) % 60
	durStr := fmt.Sprintf("%02d:%02d:%02d", h, m, s)

	errColor := ColorGreen
	if errors > 0 {
		errColor = ColorRed
	}

	fmt.Printf("\r"+ColorCyan+":: Progress: [%d/%d] :: Job [1/1] :: %.0f req/sec :: Duration: [%s] :: Errors: %s%d%s ::"+ColorReset,
		current, total, reqSec, durStr, errColor, errors, ColorCyan)
}

func printScanBanner(c Config) {
	fmt.Println("________________________________________________")
	fmt.Printf(" :: Method           : %s%s%s\n", ColorBlue, c.Method, ColorReset)
	fmt.Printf(" :: URL              : %s%s%s\n", ColorBlue, c.Target, ColorReset)
	fmt.Printf(" :: Wordlist         : %s%s%s\n", ColorBlue, c.Wordlist, ColorReset)
	fmt.Printf(" :: Follow redirects : %s%v%s\n", ColorBlue, c.FollowRedirect, ColorReset)
	fmt.Printf(" :: Timeout          : %s%d%s\n", ColorBlue, c.Timeout, ColorReset)
	fmt.Printf(" :: Threads          : %s%d%s\n", ColorBlue, c.Concurrency, ColorReset)
	fmt.Printf(" :: Matcher Codes    : %s%v%s\n", ColorBlue, mapKeys(c.MatchCodes), ColorReset)
	if len(c.FilterCodes) > 0 {
		fmt.Printf(" :: Filter Codes     : %s%v%s\n", ColorBlue, mapKeys(c.FilterCodes), ColorReset)
	}
	if len(c.FilterSize) > 0 {
		fmt.Printf(" :: Filter Size      : %s%v%s\n", ColorBlue, mapSizeKeys(c.FilterSize), ColorReset)
	}
	if c.OutputFile != "" {
		fmt.Printf(" :: Output File      : %s%s%s\n", ColorBlue, c.OutputFile, ColorReset)
	}
	if c.ErrorLog != "" {
		fmt.Printf(" :: Error Log        : %s%s%s\n", ColorBlue, c.ErrorLog, ColorReset)
	}
	fmt.Println("________________________________________________")
	fmt.Println()
}

func mapKeys(m map[int]struct{}) string {
	var keys []string
	for k := range m {
		keys = append(keys, strconv.Itoa(k))
	}
	return strings.Join(keys, ",")
}

func mapSizeKeys(m map[int64]struct{}) string {
	var keys []string
	for k := range m {
		keys = append(keys, strconv.FormatInt(k, 10))
	}
	return strings.Join(keys, ",")
}

// --- Parsing Helpers ---

// Number is the set of integer types our status/size sets are built from.
type Number interface{ ~int | ~int64 }

// parseSet parses a comma-separated list of integers into a lookup set.
// Used for both status codes (int) and byte sizes (int64).
func parseSet[T Number](input string) map[T]struct{} {
	m := make(map[T]struct{})
	for _, p := range strings.Split(input, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if v, err := strconv.ParseInt(p, 10, 64); err == nil {
			m[T(v)] = struct{}{}
		}
	}
	return m
}

// --- Input Handling ---

func isValidInput(input string) bool {
	if strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://") {
		return true
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(input, "https://"), "http://")
	host := strings.SplitN(clean, "/", 2)[0]
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" || host == "127.0.0.1" || host == "::1" || net.ParseIP(host) != nil {
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	for _, r := range host {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '.' && r != ':' && r != '_' {
			return false
		}
	}
	return true
}

// insertRunes inserts s into buf at position p, returning the new buffer
// and cursor position. Shared by literal typing and tab-completion.
func insertRunes(buf []rune, p int, s string) ([]rune, int) {
	for _, r := range s {
		rest := append([]rune{}, buf[p:]...)
		buf = append(buf[:p], r)
		buf = append(buf, rest...)
		p++
	}
	return buf, p
}

// redrawLine clears the current line and reprints prompt+buf, restoring
// the cursor to position p.
func redrawLine(prompt string, buf []rune, p int) {
	fmt.Print("\r\033[K" + prompt + string(buf))
	if len(buf) > p {
		fmt.Printf("\033[%dD", len(buf)-p)
	}
}

// setRawTerminal puts the terminal into raw (non-canonical, no-echo) mode on Unix.
func setRawTerminal() {
	if runtime.GOOS == "windows" {
		return
	}
	cmd := exec.Command("stty", "-icanon", "-echo", "-isig")
	cmd.Stdin = os.Stdin
	_ = cmd.Run()
}

// restoreTerminal restores standard canonical terminal settings on Unix.
func restoreTerminal() {
	if runtime.GOOS == "windows" {
		return
	}
	restore := exec.Command("stty", "sane")
	restore.Stdin = os.Stdin
	_ = restore.Run()
}

// readInput reads a line from stdin, supporting basic editing and Tab completion.
func readInput(prompt string, autoComp bool) string {
	fmt.Print(prompt)
	if runtime.GOOS == "windows" {
		text, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		return strings.TrimSpace(text)
	}

	setRawTerminal()
	defer restoreTerminal()

	lines := strings.Split(prompt, "\n")
	currentLinePrompt := lines[len(lines)-1]

	var buf []rune
	p := 0
	b := make([]byte, 1)

	for {
		n, err := os.Stdin.Read(b)
		if err != nil || n == 0 {
			break
		}
		char := b[0]

		switch {
		case char == 3: // Ctrl+C
			restoreTerminal()
			handleExit()
			os.Exit(0)

		case char == 13 || char == 10: // Enter
			fmt.Print("\n")
			return string(buf)

		case char == 127 || char == 8: // Backspace
			if p > 0 {
				buf = append(buf[:p-1], buf[p:]...)
				p--
				redrawLine(currentLinePrompt, buf, p)
			}

		case char == 9: // Tab
			if autoComp {
				buf, p = handleTabComplete(buf, p, currentLinePrompt)
			}

		case char == 27: // Escape sequence (arrow keys)
			seq := make([]byte, 2)
			os.Stdin.Read(seq)
			if seq[0] == '[' {
				switch seq[1] {
				case 'D':
					if p > 0 {
						p--
						fmt.Print("\033[1D")
					}
				case 'C':
					if p < len(buf) {
						p++
						fmt.Print("\033[1C")
					}
				}
			}

		case char >= 32: // Printable
			buf, p = insertRunes(buf, p, string(rune(char)))
			redrawLine(currentLinePrompt, buf, p)
		}
	}
	return string(buf)
}

// handleTabComplete implements filesystem path autocompletion for the
// custom-wordlist-path prompt.
func handleTabComplete(buf []rune, p int, prompt string) ([]rune, int) {
	currentStr := string(buf)
	path := currentStr
	if path == "" {
		path = "."
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)
	if strings.HasSuffix(currentStr, string(os.PathSeparator)) {
		dir, base = currentStr, ""
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return buf, p
	}

	var matches []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), base) {
			name := e.Name()
			if e.IsDir() {
				name += string(os.PathSeparator)
			}
			matches = append(matches, name)
		}
	}

	switch len(matches) {
	case 0:
		return buf, p
	case 1:
		buf, p = insertRunes(buf, p, matches[0][len(base):])
		redrawLine(prompt, buf, p)
		return buf, p
	default:
		sort.Strings(matches)
		common := matches[0]
		for _, m := range matches[1:] {
			for !strings.HasPrefix(m, common) {
				common = common[:len(common)-1]
			}
		}
		if len(common) > len(base) {
			buf, p = insertRunes(buf, p, common[len(base):])
			redrawLine(prompt, buf, p)
			return buf, p
		}

		// No further common prefix to auto-fill — let the user pick
		// from an interactive selector instead of dumping a flat list.
		if selected, ok := runSelector(matches); ok {
			buf, p = insertRunes(buf, p, selected[len(base):])
		}
		redrawLine(prompt, buf, p)
		return buf, p
	}
}

const selectorMaxShown = 15

// runSelector shows an arrow-key-navigable menu of candidates below the
// current input line and returns the chosen entry. ok is false if the user
// cancelled (Esc) without picking anything.
func runSelector(matches []string) (string, bool) {
	display := matches
	truncated := false
	if len(display) > selectorMaxShown {
		display = display[:selectorMaxShown]
		truncated = true
	}
	idx := 0
	fmt.Print("\n")
	linesUsed := drawSelector(display, idx, truncated, len(matches))

	b := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(b)
		if err != nil || n == 0 {
			clearSelector(linesUsed)
			return "", false
		}

		switch b[0] {
		case 3: // Ctrl+C — abort the whole program, same as readInput does
			restoreTerminal()
			handleExit()
			os.Exit(0)

		case 13, 10: // Enter — confirm selection
			clearSelector(linesUsed)
			return display[idx], true

		case 9: // Tab — cycle down, same as arrow down
			idx = (idx + 1) % len(display)
			moveCursorUp(linesUsed)
			drawSelector(display, idx, truncated, len(matches))

		case 27: // Escape or an arrow-key sequence
			seq := make([]byte, 2)
			seqN, _ := os.Stdin.Read(seq)
			if seqN == 2 && seq[0] == '[' {
				switch seq[1] {
				case 'A': // Up
					idx = (idx - 1 + len(display)) % len(display)
					moveCursorUp(linesUsed)
					drawSelector(display, idx, truncated, len(matches))
				case 'B': // Down
					idx = (idx + 1) % len(display)
					moveCursorUp(linesUsed)
					drawSelector(display, idx, truncated, len(matches))
				}
				continue
			}
			// Bare Esc — cancel without selecting
			clearSelector(linesUsed)
			return "", false
		}
	}
}

// drawSelector renders the menu header plus each candidate, marking the
// highlighted row, and returns how many terminal rows it used.
func drawSelector(display []string, idx int, truncated bool, total int) int {
	fmt.Print("\r\033[K")
	fmt.Println(ColorCyan + "   [↑/↓ or Tab: move   Enter: select   Esc: cancel]" + ColorReset)
	lines := 1
	for i, m := range display {
		fmt.Print("\r\033[K")
		if i == idx {
			fmt.Println(ColorGreen + " > " + m + ColorReset)
		} else {
			fmt.Println("   " + m)
		}
		lines++
	}
	if truncated {
		fmt.Print("\r\033[K")
		fmt.Printf(ColorYellow+"   ... and %d more (keep typing to narrow)\n"+ColorReset, total-len(display))
		lines++
	}
	return lines
}

// moveCursorUp moves the cursor up n rows without changing column.
func moveCursorUp(n int) {
	if n > 0 {
		fmt.Printf("\033[%dA", n)
	}
}

// clearSelector removes the menu block and leaves the cursor back on the
// original input line, ready for redrawLine to repaint it.
func clearSelector(linesUsed int) {
	moveCursorUp(linesUsed)
	fmt.Print("\033[J")
	fmt.Print("\033[1A")
}

// selectFrom shows an arrow-key menu of options as a standalone step (not
// nested inside readInput's own raw-mode loop), so it manages the terminal
// mode itself. Returns the chosen option and false if the user cancelled.
func selectFrom(options []string) (string, bool) {
	if runtime.GOOS == "windows" {
		return "", false
	}
	setRawTerminal()
	defer restoreTerminal()
	return runSelector(options)
}

// --- File Browser ---

const browserMaxShown = 20
const useHereLabel = "[USE THIS DIRECTORY]"

// browsePath lets the user navigate the filesystem with arrow keys instead
// of typing a path. pickDir=false returns the file the user lands on;
// pickDir=true lets them descend into folders and confirm the current one
// via the "use this directory" entry.
func browsePath(start string, pickDir bool) (string, bool) {
	if runtime.GOOS == "windows" {
		fmt.Println(ColorYellow + "[i] The interactive browser isn't available on Windows — enter the path manually." + ColorReset)
		return "", false
	}

	setRawTerminal()
	defer restoreTerminal()

	dir := start
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	idx, top, linesUsed := 0, 0, 0

	for {
		labels, isDir, err := listDirEntries(dir, pickDir)
		if err != nil {
			fmt.Printf(ColorRed+"[!] Cannot read %s: %v\n"+ColorReset, dir, err)
			parent := filepath.Dir(dir)
			if parent == dir {
				return "", false
			}
			dir = parent
			continue
		}
		if idx >= len(labels) {
			idx = 0
		}
		if idx < top {
			top = idx
		}
		if idx >= top+browserMaxShown {
			top = idx - browserMaxShown + 1
		}
		end := top + browserMaxShown
		if end > len(labels) {
			end = len(labels)
		}

		if linesUsed > 0 {
			moveCursorUp(linesUsed)
			fmt.Print("\033[J")
		}
		linesUsed = drawBrowser(dir, labels[top:end], idx-top, top > 0, end < len(labels))

		switch readNavKey() {
		case navCancel:
			moveCursorUp(linesUsed)
			fmt.Print("\033[J")
			return "", false
		case navUp:
			idx = (idx - 1 + len(labels)) % len(labels)
		case navDown:
			idx = (idx + 1) % len(labels)
		case navEnter:
			choice := labels[idx]
			switch {
			case choice == "../":
				dir, idx, top = filepath.Dir(dir), 0, 0
			case choice == useHereLabel:
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				return dir, true
			case isDir[idx]:
				dir = filepath.Join(dir, strings.TrimSuffix(choice, "/"))
				idx, top = 0, 0
			default:
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				return filepath.Join(dir, choice), true
			}
		}
	}
}

// listDirEntries builds the browser's row labels for dir: an optional
// "use this directory" entry, ".." if not at the root, then subdirectories
// and (when picking a file) regular files, directories first and
// alphabetical within each group. Symlinks are resolved with os.Stat
// (unlike os.DirEntry.IsDir, which does not follow them) since
// /usr/share/wordlists on Kali is built almost entirely out of directory
// symlinks (dirb, dirbuster, seclists, wfuzz, ...) — without this, picking
// one of those hands back the symlink itself as the "wordlist" instead of
// letting you browse into it.
func listDirEntries(dir string, pickDir bool) ([]string, []bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}

	type item struct {
		name  string
		isDir bool
	}
	items := make([]item, 0, len(entries))
	for _, e := range entries {
		isDir := e.IsDir()
		if e.Type()&os.ModeSymlink != 0 {
			if info, statErr := os.Stat(filepath.Join(dir, e.Name())); statErr == nil {
				isDir = info.IsDir()
			}
		}
		items = append(items, item{name: e.Name(), isDir: isDir})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].isDir != items[j].isDir {
			return items[i].isDir
		}
		return items[i].name < items[j].name
	})

	var labels []string
	var isDir []bool
	if pickDir {
		labels, isDir = append(labels, useHereLabel), append(isDir, false)
	}
	if parent := filepath.Dir(dir); parent != dir {
		labels, isDir = append(labels, "../"), append(isDir, true)
	}
	for _, it := range items {
		if it.isDir {
			labels = append(labels, it.name+"/")
			isDir = append(isDir, true)
		} else if !pickDir {
			labels = append(labels, it.name)
			isDir = append(isDir, false)
		}
	}
	if len(labels) == 0 {
		labels, isDir = append(labels, "(empty)"), append(isDir, false)
	}
	return labels, isDir, nil
}

// drawBrowser renders the current directory, the visible window of entries
// with the highlighted row marked, and scroll indicators, returning the
// number of terminal rows used.
func drawBrowser(dir string, shown []string, idx int, moreAbove, moreBelow bool) int {
	fmt.Println(ColorCyan + "  " + dir + ColorReset)
	fmt.Println(ColorCyan + "  [↑/↓: move   Enter: open/select   Esc: cancel]" + ColorReset)
	lines := 2
	if moreAbove {
		fmt.Println(ColorYellow + "   ^ more above" + ColorReset)
		lines++
	}
	for i, l := range shown {
		if i == idx {
			fmt.Println(ColorGreen + " > " + l + ColorReset)
		} else {
			fmt.Println("   " + l)
		}
		lines++
	}
	if moreBelow {
		fmt.Println(ColorYellow + "   v more below" + ColorReset)
		lines++
	}
	return lines
}

// navKey is a normalized keypress for menu-style navigation.
type navKey int

const (
	navNone navKey = iota
	navUp
	navDown
	navEnter
	navCancel
	navToggle
)

// readNavKey reads one logical navigation keypress (arrows, Tab, Enter,
// Esc) from stdin. The terminal must already be in raw mode.
func readNavKey() navKey {
	b := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(b)
		if err != nil || n == 0 {
			return navCancel
		}
		switch b[0] {
		case 3: // Ctrl+C — abort the whole program, same as readInput does
			restoreTerminal()
			handleExit()
			os.Exit(0)
		case 13, 10:
			return navEnter
		case 9:
			return navDown
		case 27:
			seq := make([]byte, 2)
			seqN, _ := os.Stdin.Read(seq)
			if seqN == 2 && seq[0] == '[' {
				switch seq[1] {
				case 'A':
					return navUp
				case 'B':
					return navDown
				}
				continue
			}
			return navCancel
		}
	}
}

// readMultiKey is readNavKey plus Space, used by the multi-select checklist
// to toggle the highlighted item without confirming.
func readMultiKey() navKey {
	b := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(b)
		if err != nil || n == 0 {
			return navCancel
		}
		switch b[0] {
		case 3:
			restoreTerminal()
			handleExit()
			os.Exit(0)
		case ' ':
			return navToggle
		case 13, 10:
			return navEnter
		case 9:
			return navDown
		case 27:
			seq := make([]byte, 2)
			seqN, _ := os.Stdin.Read(seq)
			if seqN == 2 && seq[0] == '[' {
				switch seq[1] {
				case 'A':
					return navUp
				case 'B':
					return navDown
				}
				continue
			}
			return navCancel
		}
	}
}

// multiSelectFrom shows a checklist below the current cursor position:
// Up/Down moves, Space or Enter toggles the highlighted item, and Enter on
// the final "Confirm Selection" row returns the checked options. Esc
// cancels and returns ok=false with the original checked set unchanged.
func multiSelectFrom(options []string, checked map[string]bool) ([]string, bool) {
	if runtime.GOOS == "windows" {
		return nil, false
	}
	setRawTerminal()
	defer restoreTerminal()

	sel := make(map[string]bool, len(checked))
	for k, v := range checked {
		sel[k] = v
	}

	idx, linesUsed := 0, 0
	confirmRow := len(options)

	for {
		rows := make([]string, 0, len(options)+1)
		for _, o := range options {
			mark := "[ ]"
			if sel[o] {
				mark = "[x]"
			}
			rows = append(rows, mark+" "+o)
		}
		rows = append(rows, "Confirm Selection")

		if linesUsed > 0 {
			moveCursorUp(linesUsed)
			fmt.Print("\033[J")
		}
		fmt.Println(ColorCyan + "  [↑/↓: move   Space/Enter: toggle   Enter on last row: confirm   Esc: cancel]" + ColorReset)
		linesUsed = 1 + drawSelector(rows, idx, false, len(rows))

		switch readMultiKey() {
		case navCancel:
			moveCursorUp(linesUsed)
			fmt.Print("\033[J")
			return nil, false
		case navUp:
			idx = (idx - 1 + len(rows)) % len(rows)
		case navDown:
			idx = (idx + 1) % len(rows)
		case navToggle:
			if idx < confirmRow {
				sel[options[idx]] = !sel[options[idx]]
			}
		case navEnter:
			if idx == confirmRow {
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				var out []string
				for _, o := range options {
					if sel[o] {
						out = append(out, o)
					}
				}
				return out, true
			}
			sel[options[idx]] = !sel[options[idx]]
		}
	}
}

// --- Settings / Default Paths ---

// PathConfig holds the user's saved default wordlist locations and status
// code filters. Empty/nil fields fall back to ShadowReaper's normal
// auto-detection and defaults.
type PathConfig struct {
	SeclistsPath    string `json:"seclists_path,omitempty"`
	HTTPSmall       string `json:"http_small,omitempty"`
	HTTPMedium      string `json:"http_medium,omitempty"`
	HTTPLarge       string `json:"http_large,omitempty"`
	HTTPTraditional string `json:"http_traditional,omitempty"`
	DNSSmall        string `json:"dns_small,omitempty"`
	DNSMedium       string `json:"dns_medium,omitempty"`
	DNSLarge        string `json:"dns_large,omitempty"`
	FilterCodes     []int  `json:"filter_codes,omitempty"`
	ErrorLog        string `json:"error_log,omitempty"`
	OutputFile      string `json:"output_file,omitempty"`
}

func configPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".config", "shadowreaper", "config.json")
}

func loadPathConfig() PathConfig {
	var cfg PathConfig
	data, err := os.ReadFile(configPath())
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(data, &cfg)
	return cfg
}

func savePathConfig(cfg PathConfig) error {
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// filterCodeOptions are the status codes offered in the settings menu's
// multi-select filter picker. Anything else can still be typed in as a
// custom code when prompted after the checklist.
var filterCodeOptions = []string{"301", "302", "307", "400", "401", "403", "404", "405", "429", "500", "502", "503"}

// runWordlistSettingsMenu lets the user configure default wordlist paths.
func runWordlistSettingsMenu(cfg *PathConfig) {
	fields := []struct {
		label string
		val   *string
		dir   bool
	}{
		{"SecLists base directory", &cfg.SeclistsPath, true},
		{"HTTP fast wordlist", &cfg.HTTPSmall, false},
		{"HTTP good coverage wordlist", &cfg.HTTPMedium, false},
		{"HTTP deep wordlist", &cfg.HTTPLarge, false},
		{"HTTP traditional wordlist", &cfg.HTTPTraditional, false},
		{"DNS fast wordlist", &cfg.DNSSmall, false},
		{"DNS better wordlist", &cfg.DNSMedium, false},
		{"DNS deep wordlist", &cfg.DNSLarge, false},
	}
	backRow := len(fields)

	idx, linesUsed := 0, 0
	for {
		setRawTerminal()
		rows := make([]string, 0, len(fields)+1)
		for _, f := range fields {
			v := *f.val
			if v == "" {
				v = "(auto-detect)"
			}
			rows = append(rows, fmt.Sprintf("%-28s %s", f.label, v))
		}
		rows = append(rows, "⬅ Back to Main Settings")

		if linesUsed > 0 {
			moveCursorUp(linesUsed)
			fmt.Print("\033[J")
		}
		fmt.Println(ColorRed + "=== Settings: Wordlist Paths ===" + ColorReset)
		linesUsed = 1 + drawSelector(rows, idx, false, len(rows))

		switch readNavKey() {
		case navCancel:
			moveCursorUp(linesUsed)
			fmt.Print("\033[J")
			return
		case navUp:
			idx = (idx - 1 + len(rows)) % len(rows)
		case navDown:
			idx = (idx + 1) % len(rows)
		case navEnter:
			if idx == backRow {
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				return
			}
			f := fields[idx]
			start := *f.val
			if start == "" {
				start = defaultBrowseStart()
			} else if !f.dir {
				start = filepath.Dir(start)
			}
			moveCursorUp(linesUsed)
			fmt.Print("\033[J")
			linesUsed = 0
			if picked, ok := browsePath(start, f.dir); ok {
				*f.val = picked
			}
		}
	}
}

// runSettingsMenu is the entry point for `-settings`/`-s`: a categorized
// arrow-key menu to view and change default wordlist paths and status-code filters.
func runSettingsMenu() {
	if runtime.GOOS == "windows" {
		fmt.Println(ColorYellow + "[i] The interactive settings menu isn't available on Windows." + ColorReset)
		return
	}

	cfg := loadPathConfig()
	defer restoreTerminal()

	idx, linesUsed := 0, 0
	for {
		setRawTerminal()

		filterLabel := "(none)"
		if len(cfg.FilterCodes) > 0 {
			parts := make([]string, len(cfg.FilterCodes))
			for i, c := range cfg.FilterCodes {
				parts[i] = strconv.Itoa(c)
			}
			filterLabel = strings.Join(parts, ",")
		}

		errLogLabel := "(disabled)"
		if cfg.ErrorLog != "" {
			errLogLabel = cfg.ErrorLog
		}

		outLabel := "(disabled)"
		if cfg.OutputFile != "" {
			outLabel = cfg.OutputFile
		}

		rows := []string{
			"📁 Wordlist Paths            (SecLists, HTTP & DNS presets)",
			fmt.Sprintf("🎯 Status Code Filters      (%s)", filterLabel),
			fmt.Sprintf("📄 Default Output File      (%s)", outLabel),
			fmt.Sprintf("📝 Default Error Log File   (%s)", errLogLabel),
			"🔄 Reset all overrides to auto-detect",
			"💾 Save & Exit",
			"❌ Discard & Exit",
		}

		if linesUsed > 0 {
			moveCursorUp(linesUsed)
			fmt.Print("\033[J")
		}
		fmt.Println(ColorRed + "=== ShadowReaper Settings ===" + ColorReset)
		linesUsed = 1 + drawSelector(rows, idx, false, len(rows))

		switch readNavKey() {
		case navCancel:
			moveCursorUp(linesUsed)
			fmt.Print("\033[J")
			fmt.Println(ColorYellow + "[i] Settings closed without saving." + ColorReset)
			return
		case navUp:
			idx = (idx - 1 + len(rows)) % len(rows)
		case navDown:
			idx = (idx + 1) % len(rows)
		case navEnter:
			switch idx {
			case 0: // Wordlist Paths category
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				linesUsed = 0
				runWordlistSettingsMenu(&cfg)
			case 1: // Status Code Filters category
				checked := make(map[string]bool, len(cfg.FilterCodes))
				for _, c := range cfg.FilterCodes {
					checked[strconv.Itoa(c)] = true
				}
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				linesUsed = 0
				if picked, ok := multiSelectFrom(filterCodeOptions, checked); ok {
					codes := make(map[int]struct{}, len(picked))
					for _, p := range picked {
						if n, err := strconv.Atoi(p); err == nil {
							codes[n] = struct{}{}
						}
					}
					extra := strings.TrimSpace(readInput(ColorGreen+"    Add any other codes (comma separated, blank to skip): "+ColorReset, false))
					for _, tok := range strings.Split(extra, ",") {
						if tok = strings.TrimSpace(tok); tok == "" {
							continue
						} else if n, err := strconv.Atoi(tok); err == nil {
							codes[n] = struct{}{}
						}
					}
					result := make([]int, 0, len(codes))
					for c := range codes {
						result = append(result, c)
					}
					sort.Ints(result)
					cfg.FilterCodes = result
				}
			case 2: // Output File configuration
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				linesUsed = 0
				fmt.Println(ColorCyan + "\n[+] Configure Default Output File Path" + ColorReset)
				fmt.Println("    Current: " + outLabel)
				fmt.Println("    Enter path (e.g. 'results.txt'). Leave blank to disable:")
				newPath := strings.TrimSpace(readInput(ColorGreen+"    Path > "+ColorReset, true))
				cfg.OutputFile = newPath
			case 3: // Error Log configuration
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				linesUsed = 0
				fmt.Println(ColorCyan + "\n[+] Configure Default Error Log Path" + ColorReset)
				fmt.Println("    Current: " + errLogLabel)
				fmt.Println("    Enter path (e.g. 'errors.log'). Leave blank to disable:")
				newPath := strings.TrimSpace(readInput(ColorGreen+"    Path > "+ColorReset, true))
				cfg.ErrorLog = newPath
			case 4: // Reset all overrides
				cfg = PathConfig{}
			case 5: // Save & Exit
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				if err := savePathConfig(cfg); err != nil {
					fmt.Printf(ColorRed+"[!] Failed to save: %v\n"+ColorReset, err)
				} else {
					fmt.Println(ColorGreen + "[+] Saved to " + configPath() + ColorReset)
				}
				return
			case 6: // Discard & Exit
				moveCursorUp(linesUsed)
				fmt.Print("\033[J")
				fmt.Println(ColorYellow + "[i] Discarded changes." + ColorReset)
				return
			}
		}
	}
}

// --- Wildcard Calibration ---

const wildcardProbeCount = 3

var randLetters = []byte("abcdefghijklmnopqrstuvwxyz0123456789")

// randomWord returns a random alphanumeric string unlikely to exist on the
// target, used to probe for wildcard/catch-all responses.
func randomWord(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = randLetters[rand.Intn(len(randLetters))]
	}
	return string(b)
}

// verifyAndCalibrateTarget checks connectivity to the target, attempts protocol fallback (HTTPS -> HTTP or HTTP -> HTTPS)
// if an incorrect scheme was used for the target/IP, and calibrates for wildcard responses.
func verifyAndCalibrateTarget(client *http.Client, cfg *Config) {
	fmt.Println(ColorBlue + "[*] Checking target connectivity..." + ColorReset)

	testURL := prepareTarget(cfg.Target, "FUZZ", "", false)
	req, err := http.NewRequest("GET", testURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", UserAgent)
		resp, doErr := client.Do(req)
		if doErr != nil {
			// If HTTPS was used but failed (e.g. server gave HTTP response to HTTPS client, or connection refused on 443),
			// probe HTTP to see if the web server is listening on plain HTTP instead.
			if strings.HasPrefix(cfg.Target, "https://") {
				altTarget := "http://" + strings.TrimPrefix(cfg.Target, "https://")
				altURL := prepareTarget(altTarget, "FUZZ", "", false)
				if altReq, altErr := http.NewRequest("GET", altURL, nil); altErr == nil {
					altReq.Header.Set("User-Agent", UserAgent)
					if altResp, altDoErr := client.Do(altReq); altDoErr == nil {
						altResp.Body.Close()
						fmt.Printf(ColorYellow+"[!] HTTPS connection failed, but HTTP is responding.\n"+ColorReset)
						fmt.Printf(ColorYellow+"[i] Automatically switched target protocol: %s -> %s\n"+ColorReset, cfg.Target, altTarget)
						cfg.Target = altTarget
					} else {
						fmt.Printf(ColorYellow+"[!] Warning: Target connectivity check returned an error (%v).\n"+ColorReset, doErr)
					}
				}
			} else {
				fmt.Printf(ColorYellow+"[!] Warning: Target connectivity check returned an error (%v).\n"+ColorReset, doErr)
			}
		} else {
			resp.Body.Close()
			fmt.Println(ColorGreen + "[+] Target is reachable." + ColorReset)
		}
	}

	calibrateWildcard(client, cfg)
}

// calibrateWildcard probes a few guaranteed-nonexistent paths. If they all
// come back with the same matched status code and byte size, the target is
// almost certainly answering every path with a catch-all response (see:
// every word in a wordlist reporting "200 live" at an identical size). In
// that case it auto-adds that size to FilterSize so the real scan doesn't
// drown in false positives.
func calibrateWildcard(client *http.Client, cfg *Config) {
	fmt.Println(ColorBlue + "[*] Calibrating: checking for wildcard/catch-all responses..." + ColorReset)

	var status int
	var size int64
	for i := 0; i < wildcardProbeCount; i++ {
		word := "shadowreaper-" + randomWord(12)
		url := prepareTarget(cfg.Target, "FUZZ", word, false)

		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", UserAgent)

		resp, err := client.Do(req)
		if err != nil {
			return // Target unreachable for probes; let the real scan surface the error.
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		resp.Body.Close()

		probeSize := resp.ContentLength
		if probeSize <= 0 {
			probeSize = int64(len(body))
		}

		if i == 0 {
			status, size = resp.StatusCode, probeSize
			continue
		}
		if resp.StatusCode != status || probeSize != size {
			fmt.Println(ColorGreen + "[+] No wildcard response detected." + ColorReset)
			return
		}
	}

	if size == 0 {
		return // Never auto-filter size 0, as 301/302 redirects frequently have body length 0
	}
	if _, matched := cfg.MatchCodes[status]; !matched {
		return // Wildcard status wouldn't be reported anyway.
	}
	if _, already := cfg.FilterSize[size]; already {
		return
	}

	fmt.Printf(ColorYellow+"[!] Wildcard response detected: nonexistent paths return status %d, size %d for every request.\n"+ColorReset, status, size)
	fmt.Printf(ColorYellow+"[!] Auto-filtering responses of size %d so real results aren't drowned out. Pass -fs to override.\n"+ColorReset, size)
	cfg.FilterSize[size] = struct{}{}
}

// --- Scan Logic ---

func prepareTarget(template, keyword, word string, isDNS bool) string {
	cleanWord := strings.TrimPrefix(word, "/")
	if strings.Contains(template, keyword) {
		return strings.ReplaceAll(template, keyword, cleanWord)
	}
	if isDNS {
		return fmt.Sprintf("%s.%s", cleanWord, template)
	}
	return fmt.Sprintf("%s/%s", strings.TrimRight(template, "/"), cleanWord)
}

// logError writes a formatted timestamped entry to the background error logger channel.
func logError(errChan chan<- string, category, target, reason string) {
	if errChan != nil {
		ts := time.Now().Format("2006-01-02 15:04:05")
		errChan <- fmt.Sprintf("[%s] [%s] %s -> %s", ts, category, target, reason)
	}
}

func checkSubdomain(r *net.Resolver, client *http.Client, cfg *Config, word string, results chan<- Result, errChan chan<- string) bool {
	domain := prepareTarget(cfg.Target, "FUZZ", word, true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Timeout)*time.Second)
	defer cancel()

	start := time.Now()
	_, err := r.LookupHost(ctx, domain)
	duration := time.Since(start)

	if err != nil {
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			return true // Valid check, domain does not exist
		}
		logError(errChan, "DNS", domain, err.Error())
		return false // Network or DNS server error
	}

	// DNS resolved — probe over HTTP for stats if available.
	req, err := http.NewRequest("GET", "http://"+domain, nil)
	if err != nil {
		results <- Result{Keyword: word, Input: domain, Status: 0, Duration: duration}
		return true
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Connection", "close")

	resp, err := client.Do(req)
	if err != nil {
		// HTTP probe failed, but DNS resolution was successful — report it as a live subdomain!
		results <- Result{
			Keyword:  word,
			Input:    domain,
			Status:   0,
			Duration: duration,
		}
		return true
	}
	defer resp.Body.Close()

	size := resp.ContentLength
	if size <= 0 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		size = int64(len(body))
	}

	loc := ""
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc = resp.Header.Get("Location")
	}

	results <- Result{
		Keyword:  word,
		Input:    domain,
		Status:   resp.StatusCode,
		Size:     size,
		Location: loc,
		Duration: duration,
	}
	return true
}

func checkHTTP(client *http.Client, cfg *Config, word string, results chan<- Result, errChan chan<- string) bool {
	url := prepareTarget(cfg.Target, "FUZZ", word, false)

	var reqBody io.Reader
	if postData := strings.ReplaceAll(cfg.Data, "FUZZ", word); postData != "" {
		reqBody = strings.NewReader(postData)
	}

	req, err := http.NewRequest(cfg.Method, url, reqBody)
	if err != nil {
		logError(errChan, "HTTP", url, err.Error())
		return false
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Connection", "keep-alive")
	for _, h := range cfg.Headers {
		if parts := strings.SplitN(h, ":", 2); len(parts) == 2 {
			val := strings.ReplaceAll(strings.TrimSpace(parts[1]), "FUZZ", word)
			req.Header.Add(strings.TrimSpace(parts[0]), val)
		}
	}

	start := time.Now()
	resp, err := client.Do(req)
	duration := time.Since(start)
	if err != nil {
		logError(errChan, "HTTP", url, err.Error())
		return false
	}
	defer resp.Body.Close()

	size := resp.ContentLength
	if size <= 0 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		size = int64(len(body))
	}

	if _, ok := cfg.FilterCodes[resp.StatusCode]; ok {
		return true
	}
	if _, ok := cfg.FilterSize[size]; ok {
		return true
	}
	if len(cfg.MatchCodes) > 0 {
		if _, ok := cfg.MatchCodes[resp.StatusCode]; !ok {
			return true
		}
	}

	loc := ""
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc = resp.Header.Get("Location")
	}

	results <- Result{
		Keyword:  word,
		Input:    url,
		Status:   resp.StatusCode,
		Size:     size,
		Location: loc,
		Duration: duration,
	}
	return true
}
