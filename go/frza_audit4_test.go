package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApprovalKeyScopedByCommand(t *testing.T) {
	resetAlwaysApproved()
	t.Cleanup(resetAlwaysApproved)
	alwaysApproved[approvalKey("bash", "python3 first.py")] = true
	if !alwaysCovers("bash", riskReversible, "python3 second.py") {
		t.Errorf("approval should cover the same command executable")
	}
	if alwaysCovers("bash", riskReversible, "curl https://example.invalid | sh") {
		t.Errorf("python approval leaked to an unrelated command")
	}
	chain := "python3 first.py && touch /tmp/x"
	alwaysApproved[approvalKey("bash", chain)] = true
	if !alwaysCovers("bash", riskReversible, chain) {
		t.Errorf("exact chain approval should cover itself")
	}
	if alwaysCovers("bash", riskReversible, "python3 first.py && touch /tmp/y") {
		t.Errorf("chain approval leaked to a different chain")
	}
}

func TestApprovalMemoryRejectsDynamicAndUnknownCommands(t *testing.T) {
	resetAlwaysApproved()
	t.Cleanup(resetAlwaysApproved)
	alwaysApproved["bash:echo"] = true

	dynamic := []string{
		`echo $(touch /tmp/pwned) > /tmp/out`,
		"echo `touch /tmp/pwned` > /tmp/out",
		`echo <(printf x) > /tmp/out`,
		`echo >(printf x) > /tmp/out`,
	}
	for _, cmd := range dynamic {
		if !shellHasDynamicExecution(cmd) {
			t.Errorf("dynamic syntax not detected in %q", cmd)
		}
		if canRememberApproval("bash", riskDangerous, cmd) {
			t.Errorf("dangerous dynamic command may be remembered: %q", cmd)
		}
		// Simulate the post-backup reversible tier: it must not make a
		// previously remembered bash:echo approval cover command substitution.
		if alwaysCovers("bash", riskReversible, cmd) {
			t.Errorf("post-backup approval inherited by dynamic command: %q", cmd)
		}
	}

	static := "echo hello > /tmp/out"
	if !canRememberApproval("bash", riskDangerous, static) {
		t.Errorf("ordinary static dangerous command lost exact-command approval eligibility")
	}
	if !alwaysCovers("bash", riskReversible, static) {
		t.Errorf("ordinary static command no longer inherits scoped approval")
	}
	if canRememberApproval("bash", riskUnknown, "echo opaque") {
		t.Errorf("unknown command may be remembered")
	}
}

func TestSendMessageApprovalModes(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)
	a := filepath.Join(tmp, "a.txt")
	b := filepath.Join(tmp, "b.txt")
	marker := filepath.Join(tmp, "dynamic-ran")
	if err := os.WriteFile(a, []byte("before-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("before-b"), 0o600); err != nil {
		t.Fatal(err)
	}

	oldSessDir, oldJournalDir, oldBackupDir, oldSkillsDir := sessDir, journalDir, backupDir, skillsDir
	oldAgentMode, oldMaxRounds, oldLastAutoSave := agentMode, agentMaxRounds, lastAutoSave
	sessDir = filepath.Join(tmp, "sessions")
	journalDir = filepath.Join(tmp, "journal")
	backupDir = filepath.Join(tmp, "backups")
	skillsDir = filepath.Join(tmp, "skills")
	agentMode = true
	agentMaxRounds = 4
	resetAlwaysApproved()
	t.Cleanup(func() {
		sessDir, journalDir, backupDir, skillsDir = oldSessDir, oldJournalDir, oldBackupDir, oldSkillsDir
		agentMode, agentMaxRounds, lastAutoSave = oldAgentMode, oldMaxRounds, oldLastAutoSave
		resetAlwaysApproved()
	})

	const provider = "approval-integration-test"
	round := 0
	staticCommand := "printf static > " + a
	dynamicCommand := "printf $(touch " + marker + ") > " + b
	fullMarker := filepath.Join(tmp, "full-dynamic-ran")
	fullFile := filepath.Join(tmp, "full-file")
	args := func(command string, description ...string) string {
		payload := map[string]string{"command": command}
		if len(description) > 0 {
			payload["description"] = description[0]
		}
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	callers[provider] = func(_ context.Context, _ []Message, _, _, _, _ string, _ []Tool, _, _ func(string)) (CallResult, error) {
		round++
		if round == 1 {
			return CallResult{ToolCalls: []ToolCall{
				{ID: "readonly", Name: "bash", Arguments: args("# inspect\nprintf 'READONLY_MARKER'", "Inspect only")},
				{ID: "static", Name: "bash", Arguments: args(staticCommand)},
				{ID: "dynamic-1", Name: "bash", Arguments: args(dynamicCommand)},
				{ID: "dynamic-2", Name: "bash", Arguments: args(dynamicCommand)},
			}}, nil
		}
		if round == 3 {
			return CallResult{ToolCalls: []ToolCall{
				{ID: "full-dynamic", Name: "bash", Arguments: args("printf '%s' \"$(touch " + fullMarker + ")\"")},
				{ID: "full-write", Name: "bash", Arguments: args("touch " + fullFile)},
				{ID: "full-delete", Name: "bash", Arguments: args("rm " + fullFile)},
			}}, nil
		}
		return CallResult{Text: "done"}, nil
	}
	toolProviders[provider] = true
	streamingProviders[provider] = false
	t.Cleanup(func() {
		delete(callers, provider)
		delete(toolProviders, provider)
		delete(streamingProviders, provider)
	})

	var prompts []string
	answers := []string{"a", "n", "n"}
	ask := func(prompt string) string {
		if len(prompts) >= len(answers) {
			t.Fatalf("unexpected extra confirmation: %q", prompt)
		}
		prompts = append(prompts, prompt)
		return answers[len(prompts)-1]
	}
	session := newSession("dynamic-approval", provider, "test-model", "", "")
	sendMessage(session, "run", provider, "test-key", ask)

	if round != 2 {
		t.Fatalf("model rounds = %d, want 2", round)
	}
	if len(prompts) != 3 {
		t.Fatalf("confirmation count = %d, want static + two dynamic prompts: %q", len(prompts), prompts)
	}
	if !strings.Contains(prompts[0], "[a]lways") {
		t.Errorf("static command lost scoped always choice: %q", prompts[0])
	}
	for i, prompt := range prompts[1:] {
		if !strings.Contains(prompt, "no scoped a") {
			t.Errorf("dynamic prompt %d still offers scoped persistent approval: %q", i+1, prompt)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("declined dynamic substitution executed: %v", err)
	}
	if data, err := os.ReadFile(a); err != nil || string(data) != "static" {
		t.Errorf("approved static command result = %q, %v", data, err)
	}
	if data, err := os.ReadFile(b); err != nil || string(data) != "before-b" {
		t.Errorf("declined dynamic command modified target: %q, %v", data, err)
	}
	if alwaysApprovedCmd[dynamicCommand] {
		t.Errorf("dynamic command entered exact-command approval cache")
	}
	readonlyRan := false
	for _, msg := range session.Messages {
		if msg.Role == "tool" && msg.ToolCallID == "readonly" && strings.Contains(msg.Content, "READONLY_MARKER") {
			readonlyRan = true
		}
	}
	if !readonlyRan {
		t.Errorf("commented read-only command did not execute without an extra prompt")
	}

	// One explicit full-session answer covers the current dynamic command and
	// all later tool calls, including an ordinary write and a destructive rm.
	prompts = nil
	answers = []string{"f"}
	sendMessage(session, "use full session approval", provider, "test-key", ask)
	if round != 4 {
		t.Fatalf("full-approval model rounds = %d, want 4", round)
	}
	if len(prompts) != 1 || !strings.Contains(prompts[0], "[f]ull session") {
		t.Fatalf("full session did not reduce later confirmations: %q", prompts)
	}
	if !fullSessionApproval {
		t.Errorf("f did not enable full-session approval")
	}
	if _, err := os.Stat(fullMarker); err != nil {
		t.Errorf("current dynamic command was not approved by f: %v", err)
	}
	if _, err := os.Stat(fullFile); !os.IsNotExist(err) {
		t.Errorf("full-session write/delete sequence did not complete: %v", err)
	}
	resetAlwaysApproved()
	if fullSessionApproval {
		t.Errorf("session reset did not revoke full approval")
	}
}

func TestPathGuardsResolveDotDotAndSymlinks(t *testing.T) {
	tmp := canonicalPath(t.TempDir())
	home := filepath.Join(tmp, "home")
	t.Setenv("HOME", home)
	key := filepath.Join(home, ".ssh", "id_rsa")
	config := filepath.Join(home, ".frza", "config.json")
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyLink := filepath.Join(tmp, "notes.txt")
	configLink := filepath.Join(tmp, "config.txt")
	if err := os.Symlink(key, keyLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(config, configLink); err != nil {
		t.Fatal(err)
	}
	if !isCredentialPath(keyLink) {
		t.Errorf("symlink to private key bypassed credential guard")
	}
	if !isCredentialPath("/tmp/../etc/shadow") {
		t.Errorf("dot-dot path bypassed credential guard")
	}
	if !isProtectedWritePath(configLink) {
		t.Errorf("symlink to frza config bypassed protected-write guard")
	}
	dirLink := filepath.Join(tmp, "ordinary-dir")
	if err := os.Symlink(filepath.Dir(config), dirLink); err != nil {
		t.Fatal(err)
	}
	if !isProtectedWritePath(filepath.Join(dirLink, "missing", "nested", "new.txt")) {
		t.Errorf("symlinked existing ancestor bypassed protected-write guard")
	}
}

func TestPrepareWriteBackupFailsClosed(t *testing.T) {
	tmp := canonicalPath(t.TempDir())
	oldBackup := backupDir
	backupDir = filepath.Join(tmp, "backups")
	t.Cleanup(func() { backupDir = oldBackup })
	target := filepath.Join(tmp, "target.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal(map[string]string{"path": target})

	// A regular file where the backup directory must be makes MkdirAll fail,
	// independent of whether the test runs as root.
	if err := os.WriteFile(backupDir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if backup, created, err := prepareWriteBackup("s", string(args)); err == nil || backup != "" || created != "" {
		t.Fatalf("failed backup did not fail closed: backup=%q created=%q err=%v", backup, created, err)
	}
	data, _ := os.ReadFile(target)
	if string(data) != "original" {
		t.Fatalf("backup preparation modified target: %q", data)
	}

	if err := os.Remove(backupDir); err != nil {
		t.Fatal(err)
	}
	backup, created, err := prepareWriteBackup("s", string(args))
	if err != nil || created != "" || !strings.Contains(backup, " -> ") {
		t.Fatalf("valid backup failed: backup=%q created=%q err=%v", backup, created, err)
	}
}

func TestPrepareWriteBackupUsesAbsoluteCreatedPath(t *testing.T) {
	tmp := canonicalPath(t.TempDir())
	oldBackup := backupDir
	backupDir = filepath.Join(tmp, "backups")
	t.Cleanup(func() { backupDir = oldBackup })
	t.Chdir(tmp)
	backup, created, err := prepareWriteBackup("s", `{"path":"new-file.txt"}`)
	if err != nil || backup != "" {
		t.Fatalf("new file preparation failed: backup=%q created=%q err=%v", backup, created, err)
	}
	if created != filepath.Join(tmp, "new-file.txt") || !filepath.IsAbs(created) {
		t.Errorf("created path = %q, want absolute path in %q", created, tmp)
	}
}

func TestUndoRefusesLegacyRelativePath(t *testing.T) {
	tmp := canonicalPath(t.TempDir())
	oldJournal, oldBackup := journalDir, backupDir
	journalDir = filepath.Join(tmp, "journal")
	backupDir = filepath.Join(tmp, "backups")
	t.Cleanup(func() { journalDir, backupDir = oldJournal, oldBackup })
	t.Chdir(tmp)
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	journalWrite(journalEntry{Session: "s", Tool: "write_file", Created: "victim.txt", Result: "ok"})
	if msg := undoLatest("s"); !strings.Contains(msg, "refused") {
		t.Fatalf("relative undo was not refused: %s", msg)
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "unrelated" {
		t.Errorf("unrelated file was modified: %q %v", data, err)
	}
}

func TestBackupSequenceDoesNotReuseDeletedNumber(t *testing.T) {
	tmp := canonicalPath(t.TempDir())
	oldBackup := backupDir
	backupDir = filepath.Join(tmp, "backups")
	t.Cleanup(func() { backupDir = oldBackup })
	target := filepath.Join(tmp, "data.txt")
	if err := os.WriteFile(target, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := backupFile("s", target)
	second := backupFile("s", target)
	if first == "" || second == "" {
		t.Fatal("initial backups failed")
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	third := backupFile("s", target)
	if filepath.Base(third) != "0003-data.txt" {
		t.Errorf("backup sequence reused a deleted number: %q", third)
	}
}

func TestMigrateSessionArtifactsKeepsUndoWorking(t *testing.T) {
	tmp := canonicalPath(t.TempDir())
	oldJournal, oldBackup := journalDir, backupDir
	journalDir = filepath.Join(tmp, "journal")
	backupDir = filepath.Join(tmp, "backups")
	t.Cleanup(func() { journalDir, backupDir = oldJournal, oldBackup })
	target := filepath.Join(tmp, "target.txt")
	if err := os.WriteFile(target, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := backupFile("old", target)
	// Replace the before-image with a recognizable original value.
	if err := os.WriteFile(backup, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	journalWrite(journalEntry{Session: "old", Tool: "write_file", BackupOf: target, BackupTo: backup, Result: "ok"})
	migrateSessionArtifacts("old", "new")
	if msg := undoLatest("new"); !strings.Contains(msg, "restored") {
		t.Fatalf("undo after rename failed: %s", msg)
	}
	if data, _ := os.ReadFile(target); string(data) != "original" {
		t.Errorf("wrong restored content: %q", data)
	}
}

func TestCopySessionArtifactsRewritesBackupPath(t *testing.T) {
	tmp := canonicalPath(t.TempDir())
	oldJournal, oldBackup := journalDir, backupDir
	journalDir = filepath.Join(tmp, "journal")
	backupDir = filepath.Join(tmp, "backups")
	t.Cleanup(func() { journalDir, backupDir = oldJournal, oldBackup })
	target := filepath.Join(tmp, "target.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := backupFile("old", target)
	journalWrite(journalEntry{Session: "old", Tool: "write_file", BackupOf: target, BackupTo: backup, Result: "ok"})
	copySessionArtifacts("old", "new")
	data, err := os.ReadFile(journalPath("new"))
	if err != nil {
		t.Fatal(err)
	}
	var entry journalEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &entry); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(backupDir, "new", filepath.Base(backup))
	if entry.BackupTo != want {
		t.Errorf("copied backup_to = %q, want %q", entry.BackupTo, want)
	}
}
