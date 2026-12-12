package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const hayabusaRelease = "4.5.2"
const hayabusaPackage = "hayabusa-4.5.2-win-x64.exe"
const hayabusaSHA256 = "80ccbe484aefeab12d869a55c6351636b140e4ee708677cc11c90724d47954f0"
const hayabusaInputMax = 512 << 20
const hayabusaDisplayMax = 400

type ruleHit struct {
	Time, Host, Channel, EventID, RecordID, Level, Rule, RuleID, File string
	MITRE                                                             []string
}
type ruleReport struct {
	Engine       string
	Files, Total int
	Hits         []ruleHit
	Warning      string
}

func hayabusaLocation() (string, string, error) {
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		return "", "", errors.New("這個版本的規則掃描只支援 Windows x64。")
	}
	app, err := os.Executable()
	if err != nil {
		return "", "", errors.New("無法定位 EventLens。")
	}
	dir := filepath.Join(filepath.Dir(app), "hayabusa")
	exe := filepath.Join(dir, hayabusaPackage)
	info, err := os.Lstat(exe)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return "", "", errors.New("尚未找到官方 Hayabusa 4.5.2 Windows x64 套件，請見安裝說明。")
	}
	f, err := os.Open(exe)
	if err != nil {
		return "", "", errors.New("無法開啟 Hayabusa。")
	}
	defer f.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, io.LimitReader(f, 64<<20)); err != nil || hex.EncodeToString(hash.Sum(nil)) != hayabusaSHA256 {
		return "", "", errors.New("Hayabusa 檔案驗證未通過，未執行。請重新下載官方套件。")
	}
	for _, sub := range []string{"rules", "config"} {
		info, err = os.Stat(filepath.Join(dir, sub))
		if err != nil || !info.IsDir() {
			return "", "", errors.New("套件缺少 rules 或 config 資料夾，請完整解壓縮。")
		}
	}
	return dir, exe, nil
}

func hitField(row map[string]json.RawMessage, names ...string) string {
	for _, name := range names {
		v := row[name]
		if len(v) == 0 {
			continue
		}
		var s string
		if json.Unmarshal(v, &s) == nil && strings.TrimSpace(s) != "" && s != "-" {
			return truncateHit(s)
		}
		var number json.Number
		if json.Unmarshal(v, &number) == nil && number != "" {
			return string(number)
		}
	}
	return ""
}

func truncateHit(s string) string {
	r := []rune(s)
	if len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return s
}

func readRuleHits(r io.Reader, labels map[string]string) (ruleReport, error) {
	result := ruleReport{Engine: "Hayabusa " + hayabusaRelease, Files: len(labels), Hits: []ruleHit{}}
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 64<<10), 4<<20)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" {
			continue
		}
		var row map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &row); err != nil || row == nil {
			return result, errors.New("無法解析規則結果。")
		}
		title := hitField(row, "RuleTitle")
		if title == "" {
			return result, errors.New("規則結果缺少標題，未當成零命中。")
		}
		result.Total++
		if len(result.Hits) >= hayabusaDisplayMax {
			continue
		}
		file := labels[strings.ToLower(filepath.Base(hitField(row, "EvtxFile", "EvtxFilename", "SourceFile")))]
		var tags []string
		_ = json.Unmarshal(row["MitreTags"], &tags)
		if len(tags) > 12 {
			tags = tags[:12]
		}
		for i := range tags {
			tags[i] = truncateHit(tags[i])
		}
		result.Hits = append(result.Hits, ruleHit{MITRE: tags,
			Time: hitField(row, "Timestamp"), Host: hitField(row, "Computer"), Channel: hitField(row, "Channel"), EventID: hitField(row, "EventID"),
			RecordID: hitField(row, "RecordID"), Level: hitField(row, "Level"), Rule: title, RuleID: hitField(row, "RuleID"), File: file,
		})
	}
	return result, scan.Err()
}

func runHayabusa(w http.ResponseWriter, r *http.Request) {
	dir, exe, err := hayabusaLocation()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, hayabusaInputMax+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "請先選擇 EVTX 檔案。", 400)
		return
	}
	job, err := os.MkdirTemp("", "eventlens-rules-")
	if err != nil {
		http.Error(w, "無法建立本機暫存。", 500)
		return
	}
	defer os.RemoveAll(job)
	input := filepath.Join(job, "input")
	if os.Mkdir(input, 0700) != nil {
		http.Error(w, "無法建立本機暫存。", 500)
		return
	}
	labels := map[string]string{}
	remaining := int64(hayabusaInputMax)
	for {
		part, e := mr.NextPart()
		if e == io.EOF {
			break
		}
		if e != nil || len(labels) >= 32 || part.FormName() != "files" || !strings.EqualFold(filepath.Ext(part.FileName()), ".evtx") {
			http.Error(w, "單次最多 32 個 EVTX 檔，合計最多 512 MB。", 400)
			return
		}
		var magic [8]byte
		if _, e = io.ReadFull(part, magic[:]); e != nil || string(magic[:]) != "ElfFile\x00" || remaining < 8 {
			http.Error(w, "所選檔案不是可辨識的 EVTX，或超過大小限制。", 400)
			return
		}
		name := strconv.Itoa(len(labels)+1) + ".evtx"
		dest, e := os.OpenFile(filepath.Join(input, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			http.Error(w, "無法建立本機暫存檔。", 500)
			return
		}
		_, writeErr := dest.Write(magic[:])
		remaining -= 8
		n, copyErr := io.Copy(dest, io.LimitReader(part, remaining+1))
		closeErr := dest.Close()
		if writeErr != nil || closeErr != nil {
			http.Error(w, "無法寫入本機暫存檔。", 500)
			return
		}
		if copyErr != nil || n > remaining {
			http.Error(w, "檔案未讀完或超過 512 MB。", 413)
			return
		}
		remaining -= n
		labels[name] = truncateHit(part.FileName())
		part.Close()
	}
	if len(labels) == 0 {
		http.Error(w, "請先選擇 EVTX 檔案。", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	output := filepath.Join(job, "result.jsonl")
	cmd := exec.CommandContext(ctx, exe, "dfir-timeline", "-d", input, "-A", "-a", "-w", "--utc", "--rfc-3339", "-b", "-t", "jsonl", "-p", "super-verbose", "--no-color", "-o", output,
		"-r", filepath.Join(dir, "rules"), "-c", filepath.Join(dir, "rules", "config"))
	cmd.Dir = job
	hide(cmd)
	var std bounded
	cmd.Stdout = &std
	cmd.Stderr = &std
	if err = cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			http.Error(w, "規則掃描超時。請減少檔案後重試。", 504)
			return
		}
		http.Error(w, "Hayabusa 未能完成掃描；請確認官方套件完整並重試。", 422)
		return
	}

	f, err := os.Open(output)

	if err != nil {
		if errors.Is(err, syscall.Errno(225)) || errors.Is(err, syscall.Errno(226)) {
			http.Error(w, "Windows 安全防護阻擋了掃描輸出，沒有停用或變更防護；本次結果無法驗證。", 422)
			return
		}
		http.Error(w, "Hayabusa 未產生可核對的輸出，不能判定零命中。", 422)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() > 128<<20 {
		http.Error(w, "掃描結果過大或無法讀取。請減少檔案後重試。", 422)
		return
	}
	result, err := readRuleHits(f, labels)
	if err != nil {
		http.Error(w, "掃描輸出不完整，不能判定零命中。", 422)
		return
	}
	if logs, _ := filepath.Glob(filepath.Join(job, "logs", "*")); len(logs) > 0 {
		result.Warning = "Hayabusa 有記錄讀取或解析警告；結果可能不完整。"
	}
	if strings.Contains(strings.ToLower(std.String()), "error log") {
		result.Warning = "Hayabusa 有記錄讀取或解析警告；結果可能不完整。"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
