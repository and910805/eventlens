package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf16"
)

//go:embed ui.html ui.css ui.js topology.js
var ui embed.FS

type Event struct {
	At                                           time.Time
	Host, Channel, Record, Source, Account, Kind string
	Code                                         int
	Destination                                  string
}
type Finding struct {
	Title, Reason, Caution string
	Events                 []Event
}
type ChannelCoverage struct {
	Channel, State string
	Count          int
}
type Report struct {
	Mode, System                 string
	Events                       []Event
	Findings                     []Finding
	Notes                        []string
	Scanned, FindingTotal, Hosts int
	EventCounts                  map[string]int
	Coverage                     []ChannelCoverage
	Topology                     []TopologyEdge
	TopologyTotal                int
}

const maxRecords = 12000
const maxFindings = 100
const maxBytes = 40 << 20

func blank(v string) string {
	if v == "" || v == "-" {
		return ""
	}
	return strings.ToLower(v)
}
func sourceIP(s string) string {
	ip := net.ParseIP(s)
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
		return ""
	}
	return ip.String()
}
func analyze(events []Event) []Finding {
	sort.SliceStable(events, func(i, j int) bool { return events[i].At.Before(events[j].At) })
	found := []Finding{}
	byKey := map[string][]Event{}
	for _, e := range events {
		if e.Kind == "auditclear" {
			found = append(found, Finding{"安全性日誌遭清除", "Windows 記錄到安全性稽核日誌清除。", "可能是核准維護；不能推論其他日誌也被清除。", []Event{e}})
		}
		ip := sourceIP(e.Source)
		if ip == "" || blank(e.Account) == "" || e.Host == "" {
			continue
		}
		key := e.Host + "\x00" + ip + "\x00" + strings.ToLower(e.Account)
		prev := byKey[key]
		start := 0
		for start < len(prev) && e.At.Sub(prev[start].At) > 10*time.Minute {
			start++
		}
		prev = prev[start:]
		if e.Kind == "failure" {
			if len(prev) >= 12 {
				prev = prev[1:]
			}
			byKey[key] = append(prev, e)
		}
		if e.Kind == "success" {
			if len(prev) >= 3 {
				chain := append(append([]Event{}, prev...), e)
				found = append(found, Finding{"連續登入失敗後成功", "同一主機、來源 IP 和帳號，10 分鐘內至少三次失敗後成功。", "也可能是使用者輸錯密碼。請核對登入方式、裝置及維護紀錄。", chain})
			}
			delete(byKey, key)
		}
	}
	sort.SliceStable(found, func(i, j int) bool {
		return found[i].Events[len(found[i].Events)-1].At.After(found[j].Events[len(found[j].Events)-1].At)
	})
	return found
}

type evt struct {
	Provider struct {
		Name string `xml:"Name,attr"`
	} `xml:"System>Provider"`
	ID      int    `xml:"System>EventID"`
	Host    string `xml:"System>Computer"`
	Channel string `xml:"System>Channel"`
	Record  string `xml:"System>EventRecordID"`
	Stamp   struct {
		Time string `xml:"SystemTime,attr"`
	} `xml:"System>TimeCreated"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

func xmlBytes(raw []byte) []byte {
	offset := 0
	if len(raw) >= 2 && raw[0] == 255 && raw[1] == 254 {
		offset = 2
	}
	if offset > 0 || (len(raw) > 3 && raw[0] == '<' && raw[1] == 0) {
		units := make([]uint16, 0, (len(raw)-offset)/2)
		for i := offset; i+1 < len(raw); i += 2 {
			units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
		}
		return []byte(strings.Replace(string(utf16.Decode(units)), `encoding="UTF-16"`, `encoding="UTF-8"`, 1))
	}
	return bytes.TrimPrefix(raw, []byte{239, 187, 191})
}
func parseWindows(raw []byte, rawCount *int) ([]Event, error) {
	d := xml.NewDecoder(bytes.NewReader(xmlBytes(raw)))
	out := []Event{}
	for {
		t, e := d.Token()
		if e != nil {
			if e.Error() == "EOF" {
				return out, nil
			}
			return out, e
		}
		s, ok := t.(xml.StartElement)
		if !ok || s.Name.Local != "Event" {
			continue
		}
		if rawCount != nil {
			*rawCount += 1
		}
		var x evt
		if e = d.DecodeElement(&x, &s); e != nil {
			return out, e
		}
		ts, e := time.Parse(time.RFC3339Nano, x.Stamp.Time)
		if e != nil {
			continue
		}
		data := map[string]string{}
		for _, p := range x.Data {
			data[p.Name] = strings.TrimSpace(p.Value)
		}
		kind := ""
		ip := data["IpAddress"]
		destination := ""
		account := data["TargetUserName"]
		if dom := blank(data["TargetDomainName"]); dom != "" && blank(account) != "" {
			account = dom + "\\" + account
		}
		switch {
		case x.Channel == "Security" && x.Provider.Name == "Microsoft-Windows-Security-Auditing" && x.ID == 4625:
			kind = "failure"
		case x.Channel == "Security" && x.Provider.Name == "Microsoft-Windows-Security-Auditing" && x.ID == 4624:
			kind = "success"
		case x.Channel == "Security" && x.Provider.Name == "Microsoft-Windows-Eventlog" && x.ID == 1102:
			kind = "auditclear"
		case x.Channel == "Security" && x.Provider.Name == "Microsoft-Windows-Security-Auditing" && x.ID == 5145:
			kind = "share"
			account = data["SubjectUserName"]
		case x.Channel == "System" && x.Provider.Name == "Service Control Manager" && x.ID == 7045:
			kind = "service"
		case strings.HasPrefix(x.Channel, "Microsoft-Windows-Sysmon") && x.Provider.Name == "Microsoft-Windows-Sysmon" && x.ID == 3:
			kind = "network"
			ip = data["SourceIp"]
			destination = sourceIP(data["DestinationIp"])
			account = data["User"]
		}
		if kind != "" {
			out = append(out, Event{ts, x.Host, x.Channel, x.Record, sourceIP(ip), blank(account), kind, x.ID, destination})
		}
	}
}

type bounded struct {
	bytes.Buffer
	exceeded bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxBytes {
		b.exceeded = true
		return 0, fmt.Errorf("output cap")
	}
	return b.Buffer.Write(p)
}

func channelFailure(ctx context.Context, capped bool, err error) string {
	if capped {
		return "資料量超出本次讀取上限，請縮短分析時間。"
	}
	if ctx.Err() != nil {
		return "讀取逾時，請縮短分析時間。"
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return channelExitMessage(exit.ExitCode())
	}
	return channelExitMessage(-1)
}
func channelExitMessage(code int) string {
	switch code {
	case 5:
		return "權限不足，請用具備讀取權限的帳號。"
	case 4201:
		return "Windows 目前無法開啟此事件日誌（4201）。即使服務正在執行，這個通道仍可能無法查詢。"
	case 15007:
		return "這台電腦沒有此事件通道。"
	default:
		return "Windows 沒有成功讀取此通道。"
	}
}
func winExe(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", name)
}
func collect(ctx context.Context, hours int, forwarded bool) Report {
	report := Report{Mode: "local", System: runtime.GOOS, Events: []Event{}, Findings: []Finding{}, Notes: []string{}}
	if runtime.GOOS != "windows" {
		report.Notes = append(report.Notes, "此預覽提供跨平台 GUI 與演示；macOS／Linux 即時採集未接通。")
		return report
	}
	channels := []struct{ channel, filter string }{
		{"Security", "(EventID=4624 or EventID=4625 or EventID=1102 or EventID=5145)"},
		{"System", "(EventID=7045)"},
		{"Microsoft-Windows-Sysmon/Operational", "(EventID=3)"},
	}
	if forwarded {
		channels = append(channels, struct{ channel, filter string }{"ForwardedEvents", "(EventID=4624 or EventID=4625 or EventID=1102 or EventID=5145 or EventID=7045 or EventID=3)"})
	}
	seen := map[string]bool{}
	for _, c := range channels {
		coverage := ChannelCoverage{Channel: c.channel, State: "unread"}
		if ctx.Err() != nil {
			report.Notes = append(report.Notes, "採集已達時間上限，以下為部分結果。")
			report.Coverage = append(report.Coverage, coverage)
			continue
		}
		q := fmt.Sprintf("/q:*[System[%s and TimeCreated[timediff(@SystemTime) <= %d]]]", c.filter, hours*3600000)
		cmd := exec.CommandContext(ctx, winExe("wevtutil.exe"), "qe", c.channel, "/f:xml", "/uni:true", "/e:Events", "/rd:true", "/c:"+fmt.Sprint(maxRecords), q)
		hide(cmd)
		var buf bounded
		cmd.Stdout = &buf
		if e := cmd.Run(); e != nil {
			report.Coverage = append(report.Coverage, coverage)
			report.Notes = append(report.Notes, c.channel+" 無法讀取："+channelFailure(ctx, buf.exceeded, e))
			continue
		}
		rawCount := 0
		es, e := parseWindows(buf.Bytes(), &rawCount)
		if e != nil {
			report.Coverage = append(report.Coverage, coverage)
			report.Notes = append(report.Notes, c.channel+" 解析失敗，未納入；請確認事件通道。")
			continue
		}
		coverage.State, coverage.Count = "read", len(es)
		if rawCount >= maxRecords {
			coverage.State = "partial"
			report.Notes = append(report.Notes, c.channel+" 已達筆數上限；縮短區間可查更多細節。")
		}
		report.Coverage = append(report.Coverage, coverage)
		for _, e := range es {
			key := e.Host + "|" + e.Channel + "|" + e.Record + "|" + e.At.Format(time.RFC3339Nano)
			if !seen[key] {
				seen[key] = true
				report.Events = append(report.Events, e)
			}
		}
	}
	summarize(&report)
	sort.SliceStable(report.Events, func(i, j int) bool { return report.Events[i].At.After(report.Events[j].At) })
	if len(report.Events) > 1000 {
		report.Notes = append(report.Notes, "總覽只顯示最近 1,000 筆；規則已分析本次擷取的全部紀錄。")
		report.Events = report.Events[:1000]
	}
	return report
}
func summarize(report *Report) {
	report.Scanned = len(report.Events)
	report.Topology, report.TopologyTotal = observedTopology(report.Events)
	hosts := make(map[string]struct{})
	report.EventCounts = make(map[string]int)
	for _, e := range report.Events {
		report.EventCounts[e.Kind]++
		if e.Host != "" {
			hosts[e.Host] = struct{}{}
		}
	}
	report.Hosts = len(hosts)
	report.Findings = analyze(report.Events)
	report.FindingTotal = len(report.Findings)
	if report.FindingTotal > maxFindings {
		report.Findings = report.Findings[:maxFindings]
	}
}
func demo() Report {
	t := time.Date(2026, 1, 12, 0, 0, 0, 0, time.UTC)
	ev := []Event{}
	for i := 0; i < 5; i++ {
		e := Event{t.Add(time.Duration(i) * time.Minute), "WS-DEMO-02", "Security", fmt.Sprint(1031 + i), "192.0.2.52", "demo.operator", "failure", 4625, ""}
		if i == 4 {
			e.Kind = "success"
			e.Code = 4624
		}
		ev = append(ev, e)
	}
	ev = append(ev, Event{t.Add(6 * time.Minute), "FS-DEMO-01", "Security", "871", "192.0.2.52", "demo.worker", "share", 5145, ""},
		Event{t.Add(13 * time.Minute), "FS-DEMO-01", "Security", "880", "", "", "auditclear", 1102, ""})
	r := Report{Mode: "demo", System: runtime.GOOS, Events: ev, Notes: []string{"這是合成示例，不是這台電腦的日誌。"}}
	summarize(&r)
	return r
}
func openBrowser(url string) {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command(winExe("rundll32.exe"), "url.dll,FileProtocolHandler", url)
	case "darwin":
		c = exec.Command("/usr/bin/open", url)
	default:
		c = exec.Command("xdg-open", url)
	}
	hide(c)
	go c.Run()
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "--mcp" {
		if err := runMCP(os.Args[2:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--self-test" {
		if len(demo().Findings) != 2 {
			os.Exit(1)
		}
		return
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return
	}
	token := make([]byte, 24)
	if _, e = rand.Read(token); e != nil {
		l.Close()
		return
	}
	prefix := "/" + hex.EncodeToString(token) + "/"
	addr := l.Addr().String()
	var active, closing atomic.Bool
	sysmon := newSysmonSetup()
	var latestCase atomic.Pointer[caseSummary]
	var server *http.Server
	shutdownDone := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != addr || !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		path := strings.TrimPrefix(r.URL.Path, prefix)
		if path == "api/sysmon-status" && r.Method == "GET" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(sysmon.snapshot())
			return
		}
		if path == "api/sysmon-check" && r.Method == "GET" {
			ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
			defer cancel()
			readback := checkSysmon(ctx)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(struct {
				sysmonCheck
				Message string
			}{readback, readback.describe()})
			return
		}
		if path == "api/demo" && r.Method == "GET" {
			w.Header().Set("Content-Type", "application/json")
			result := demo()
			summary := exportCase(result)
			latestCase.Store(&summary)
			json.NewEncoder(w).Encode(result)
			return
		}
		if (path == "api/rules" || path == "api/scan" || path == "api/close" || path == "api/export" || path == "api/sysmon-settings" || path == "api/sysmon-initialize") && r.Method == "POST" {
			if r.Header.Get("Origin") != "http://"+addr {
				http.Error(w, "Origin rejected", 403)
				return
			}
			if path == "api/rules" {
				if !active.CompareAndSwap(false, true) {
					http.Error(w, "已有分析正在進行。", http.StatusConflict)
					return
				}
				defer active.Store(false)
				runHayabusa(w, r)
				return
			}
			if path == "api/sysmon-initialize" {
				var input struct{ Confirm bool }
				if decodeStrict(http.MaxBytesReader(w, r.Body, 128), &input) != nil || !input.Confirm {
					http.Error(w, "請先確認要初始化 Sysmon。", http.StatusBadRequest)
					return
				}
				job, started := sysmon.start()
				w.Header().Set("Content-Type", "application/json")
				if started {
					w.WriteHeader(http.StatusAccepted)
				} else {
					w.WriteHeader(http.StatusConflict)
				}
				json.NewEncoder(w).Encode(job)
				return
			}
			if path == "api/sysmon-settings" {
				if runtime.GOOS != "windows" {
					http.Error(w, "Windows only", http.StatusNotImplemented)
					return
				}
				// Only opens the Windows feature manager. No installer, elevation, or setting change is run.
				cmd := exec.Command(winExe("OptionalFeatures.exe"))
				if err := cmd.Start(); err != nil {
					http.Error(w, "Could not open Windows Features", http.StatusServiceUnavailable)
					return
				}
				go func() { _ = cmd.Wait() }()
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if path == "api/export" {
				summary := latestCase.Load()
				if summary == nil || !summary.valid() || active.Load() {
					http.Error(w, "Run a completed scan or load the demonstration first", http.StatusConflict)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Disposition", "attachment; filename=eventlens-redacted-case.json")
				json.NewEncoder(w).Encode(summary)
				return
			}
			if path == "api/close" {
				w.WriteHeader(http.StatusNoContent)
				if !closing.Swap(true) {
					go func() {
						defer close(shutdownDone)
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						_ = server.Shutdown(ctx)
					}()
				}
				return
			}
			if !active.CompareAndSwap(false, true) {
				http.Error(w, "Busy", 409)
				return
			}
			defer active.Store(false)
			var input struct {
				Hours     int
				Forwarded bool
			}
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 512)).Decode(&input) != nil || (input.Hours != 1 && input.Hours != 6 && input.Hours != 24 && input.Hours != 72) {
				http.Error(w, "Invalid range", 400)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer cancel()
			result := collect(ctx, input.Hours, input.Forwarded)
			summary := exportCase(result)
			latestCase.Store(&summary)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(result)
			return
		}
		if r.Method != "GET" {
			http.Error(w, "Method not allowed", 405)
			return
		}
		m := map[string]string{"": "text/html; charset=utf-8", "ui.css": "text/css; charset=utf-8", "ui.js": "text/javascript; charset=utf-8", "topology.js": "text/javascript; charset=utf-8"}
		typ, ok := m[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if path == "" {
			path = "ui.html"
		}
		b, e := ui.ReadFile(path)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", typ)
		w.Write(b)
	})
	server = &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 3 * time.Minute, IdleTimeout: 30 * time.Second}
	url := "http://" + addr + prefix
	if len(os.Args) == 2 && os.Args[1] == "--no-browser" {
		fmt.Println(url)
	} else {
		openBrowser(url)
	}
	_ = server.Serve(l)
	if closing.Load() {
		<-shutdownDone
	}
}
