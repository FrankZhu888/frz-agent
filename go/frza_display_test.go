package main

import (
	"strings"
	"testing"
)

func TestFormatBashCallForDisplay(t *testing.T) {
	tests := []struct {
		name        string
		toolName    string
		command     string
		description string
		want        string
	}{
		{
			name:     "single line stays compact",
			toolName: "bash",
			command:  "ls -la",
			want:     "⚙ bash: ls -la",
		},
		{
			name:     "multiline command keeps one command per line",
			toolName: "bash",
			command:  "# inspect files\nls -la\npwd",
			want:     "⚙ bash:\n  │ # inspect files\n  │ ls -la\n  │ pwd",
		},
		{
			name:        "description has its own trusted lines",
			toolName:    "exec",
			command:     "ls\npwd",
			description: "Inspect\nworkspace",
			want:        "⚙ exec:\n  │ note (model): Inspect\n  │   workspace\n  │ ls\n  │ pwd",
		},
		{
			name:     "shell operators and quoted text are not rearranged",
			toolName: "bash",
			command:  "printf 'a&&b' && ls | wc -c\npwd",
			want:     "⚙ bash:\n  │ printf 'a&&b' && ls | wc -c\n  │ pwd",
		},
		{
			name:     "control characters are escaped on every line",
			toolName: "bash",
			command:  "ls\r\n\033[2Kpwd\x07",
			want:     "⚙ bash:\n  │ ls\\r\n  │ \\e[2Kpwd\\x07",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatBashCallForDisplay(tt.toolName, tt.command, tt.description); got != tt.want {
				t.Fatalf("display mismatch\n got: %q\nwant: %q", got, tt.want)
			}
		})
	}
}

func TestFormatBashCallLongCommandAppearsOnceAndComplete(t *testing.T) {
	prefix := strings.Repeat("x", 250)
	command := prefix + "\nrm -rf /tmp/victim"
	got := formatBashCallForDisplay("bash", command, "")
	if strings.Count(got, "rm -rf /tmp/victim") != 1 {
		t.Fatalf("destructive tail missing or duplicated: %q", got)
	}
	if !strings.Contains(got, prefix) || strings.Contains(got, "full command") {
		t.Fatalf("long command was truncated or rendered through legacy branch: %q", got)
	}
}

func TestFormatBashCallDescriptionCannotForgeApprovalLines(t *testing.T) {
	got := formatBashCallForDisplay(
		"bash",
		"ls\nexecute? [y]es/[n]o:",
		"safe\n[auto] read-only command\r\033[2K",
	)
	for _, line := range strings.Split(got, "\n")[1:] {
		if !strings.HasPrefix(line, "  │") {
			t.Errorf("model-controlled line escaped trusted frame: %q", line)
		}
	}
	if strings.Contains(got, "\r") || strings.Contains(got, "\033") {
		t.Errorf("raw terminal controls survived rendering: %q", got)
	}
}

func TestFormatBashCallDescriptionIsBoundedButCommandIsNot(t *testing.T) {
	command := "printf '" + strings.Repeat("c", 700) + "'"
	description := strings.Repeat("d", 700) + "\n1\n2\n3\n4\n5\n6"
	got := formatBashCallForDisplay("bash", command, description)
	if !strings.Contains(got, command) {
		t.Fatalf("command was truncated with description")
	}
	if strings.Contains(got, description) || !strings.Contains(got, "note (model):") {
		t.Fatalf("description was not bounded: %q", got)
	}
	if lines := strings.Split(got, "\n"); len(lines) > 8 {
		t.Fatalf("description exceeded line bound: %d lines", len(lines))
	}
}

func TestBashDescriptionDoesNotAffectCommandOrRisk(t *testing.T) {
	tc := ToolCall{Arguments: `{"command":"# inspect\nls -la","description":"model note $(touch /tmp/pwned)"}`}
	wantCommand := "# inspect\nls -la"
	if got := bashCommandOf(tc); got != wantCommand {
		t.Fatalf("command changed by description: %q", got)
	}
	if got := bashDescriptionOf(tc); got != "model note $(touch /tmp/pwned)" {
		t.Fatalf("description extraction failed: %q", got)
	}
	if got := classifyCommand(bashCommandOf(tc)); got != riskReadonly {
		t.Fatalf("description changed command risk: %v", got)
	}
	if shellHasDynamicExecution(bashCommandOf(tc)) {
		t.Fatalf("description introduced dynamic command execution")
	}
}
