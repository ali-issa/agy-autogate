package main

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxTrackedFiles = 500
	maxDirWalkFiles = 500
)

var (
	envAssignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

	transparentWrappers = map[string]struct{}{
		"command": {}, "builtin": {}, "nohup": {}, "nice": {}, "time": {}, "sudo": {}, "env": {},
	}
	deleteCommands = map[string]struct{}{
		"rm": {}, "unlink": {}, "rmdir": {},
	}
	gitGlobalValueFlags = map[string]struct{}{
		"-C": {}, "-c": {}, "--git-dir": {}, "--work-tree": {},
		"--namespace": {}, "--config-env": {}, "--exec-path": {},
	}
	ghDestructiveSubcommands = map[string]struct{}{
		"repo\x00delete":     {},
		"repo\x00archive":    {},
		"release\x00delete":  {},
		"issue\x00delete":    {},
		"pr\x00close":        {},
		"secret\x00delete":   {},
		"secret\x00remove":   {},
		"variable\x00delete": {},
		"ssh-key\x00delete":  {},
		"gpg-key\x00delete":  {},
	}
)

func splitCommandChain(cmdline string) [][]string {
	var segments [][]string
	var current []string
	var buf strings.Builder
	hasToken := false
	var quote byte
	limit := min(len(cmdline), maxCommandChars)

	flushToken := func() {
		if hasToken {
			current = append(current, buf.String())
			buf.Reset()
			hasToken = false
		}
	}
	flushSegment := func() {
		flushToken()
		if len(current) > 0 {
			segments = append(segments, current)
			current = nil
		}
	}

	for i := 0; i < limit; {
		ch := cmdline[i]
		switch quote {
		case 0:
			if ch == ';' || ch == '\n' || ch == '\r' || ch == '(' || ch == ')' || ch == '{' || ch == '}' {
				flushSegment()
				i++
				continue
			}
			if ch == '|' || ch == '&' {
				flushSegment()
				if i+1 < limit && (cmdline[i+1] == '|' || cmdline[i+1] == '&') {
					i += 2
				} else {
					i++
				}
				continue
			}
			if ch == ' ' || ch == '\t' {
				flushToken()
				i++
				continue
			}
			if ch == '\'' || ch == '"' {
				quote = ch
				hasToken = true
				i++
				continue
			}
			if ch == '\\' && i+1 < limit {
				buf.WriteByte(cmdline[i+1])
				hasToken = true
				i += 2
				continue
			}
			buf.WriteByte(ch)
			hasToken = true
			i++
		case '\'':
			if ch == '\'' {
				quote = 0
			} else {
				buf.WriteByte(ch)
			}
			i++
		case '"':
			if ch == '"' {
				quote = 0
				i++
			} else if ch == '\\' && i+1 < limit {
				buf.WriteByte(cmdline[i+1])
				i += 2
			} else {
				buf.WriteByte(ch)
				i++
			}
		}
	}
	flushSegment()
	return segments
}

func unwrapCommand(argv []string) []string {
	i := 0
	for i < len(argv) {
		tok := argv[i]
		if envAssignRe.MatchString(tok) {
			i++
			continue
		}
		if _, ok := transparentWrappers[filepath.Base(tok)]; ok {
			i++
			for i < len(argv) && (strings.HasPrefix(argv[i], "-") || envAssignRe.MatchString(argv[i])) {
				i++
			}
			continue
		}
		break
	}
	return argv[i:]
}

func checkDestructiveVCS(segments [][]string) string {
	for _, rawSeg := range segments {
		argv := unwrapCommand(rawSeg)
		if len(argv) < 2 {
			continue
		}
		cmd := filepath.Base(argv[0])

		switch cmd {
		case "git":
			idx := 1
			for idx < len(argv) && strings.HasPrefix(argv[idx], "-") {
				if _, takesVal := gitGlobalValueFlags[argv[idx]]; takesVal {
					idx += 2
				} else {
					idx++
				}
			}
			if idx >= len(argv) {
				continue
			}
			sub := argv[idx]
			rest := argv[idx+1:]
			switch sub {
			case "push":
				var pos []string
				for _, a := range rest {
					switch {
					case a == "-f" || a == "--force" || a == "--force-with-lease" ||
						a == "--force-if-includes" || a == "--delete" || a == "-d" ||
						a == "--mirror" || strings.HasPrefix(a, "--force-with-lease="):
						return "destructive git push blocked in unattended mode"
					case !strings.HasPrefix(a, "-"):
						pos = append(pos, a)
					}
				}
				if len(pos) > 1 {
					for _, refspec := range pos[1:] {
						if strings.HasPrefix(refspec, "+") || strings.HasPrefix(refspec, ":") {
							return "destructive git push refspec blocked in unattended mode"
						}
					}
				}
			case "reset":
				if slices.Contains(rest, "--hard") || slices.Contains(rest, "--merge") {
					return "git reset --hard/--merge blocked in unattended mode"
				}
			case "clean":
				if !slices.Contains(rest, "-n") && !slices.Contains(rest, "--dry-run") {
					return "git clean blocked in unattended mode"
				}
			case "branch":
				hasForce := slices.Contains(rest, "-f") || slices.Contains(rest, "--force")
				hasDel := slices.Contains(rest, "-d") || slices.Contains(rest, "--delete")
				if slices.Contains(rest, "-D") || (hasForce && hasDel) {
					return "git branch -D blocked in unattended mode"
				}
			case "checkout":
				if slices.Contains(rest, "--") || slices.Contains(rest, ".") ||
					slices.Contains(rest, "-f") || slices.Contains(rest, "--force") {
					return "destructive git checkout blocked in unattended mode"
				}
			case "restore":
				hasStaged := slices.Contains(rest, "-S") || slices.Contains(rest, "--staged")
				hasWorktree := slices.Contains(rest, "-W") || slices.Contains(rest, "--worktree")
				if !(hasStaged && !hasWorktree) {
					return "git restore worktree discard blocked in unattended mode"
				}
			}
		case "gh":
			if len(argv) >= 3 {
				if _, ok := ghDestructiveSubcommands[argv[1]+"\x00"+argv[2]]; ok {
					return "destructive gh " + argv[1] + " " + argv[2] + " blocked in unattended mode"
				}
			}
		}
	}
	return ""
}

func isWithinDir(target, root string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

func isTempChild(resolvedTarget string) bool {
	roots := []string{safeRealpath(os.TempDir())}
	if st, err := os.Stat("/tmp"); err == nil && st.IsDir() {
		tmpReal := safeRealpath("/tmp")
		if !slices.Contains(roots, tmpReal) {
			roots = append(roots, tmpReal)
		}
	}
	for _, root := range roots {
		if resolvedTarget != root && isWithinDir(resolvedTarget, root) {
			return true
		}
	}
	return false
}

func isAgentSkillPath(resolvedTarget string) bool {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	roots := []string{
		filepath.Join(home, ".gemini", "config", "plugins"),
		filepath.Join(home, ".gemini", "antigravity-cli", "builtin"),
		filepath.Join(home, ".agents", "skills"),
	}
	for _, root := range roots {
		realRoot := safeRealpath(root)
		if resolvedTarget != realRoot && isWithinDir(resolvedTarget, realRoot) {
			return true
		}
	}
	return false
}

func isWorkspaceRoot(resolvedTarget string, workspaces []string) bool {
	for _, ws := range workspaces {
		if ws != "" && resolvedTarget == safeRealpath(expandHome(ws)) {
			return true
		}
	}
	return false
}

func runGit(workDir string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	fullArgs := append([]string{"-C", workDir}, args...)
	out, err := exec.CommandContext(ctx, "git", fullArgs...).Output()
	if err != nil {
		return "", false
	}
	return string(out), true
}

func gitWorkDir(resolvedPath string) string {
	if st, err := os.Stat(resolvedPath); err == nil && st.IsDir() {
		return resolvedPath
	}
	return filepath.Dir(resolvedPath)
}

func isGitTracked(resolvedPath string) bool {
	dir := gitWorkDir(resolvedPath)
	out, ok := runGit(dir, "ls-files", "--", resolvedPath)
	return ok && strings.TrimSpace(out) != ""
}

func isGitCleanTracked(resolvedPath string) bool {
	dir := gitWorkDir(resolvedPath)
	lsOut, ok := runGit(dir, "ls-files", "--", resolvedPath)
	if !ok || strings.TrimSpace(lsOut) == "" {
		return false
	}
	stOut, ok := runGit(dir, "status", "--porcelain=v1", "--untracked-files=all", "--", resolvedPath)
	return ok && strings.TrimSpace(stOut) == ""
}

func appendCapped(items []string, val string) []string {
	if slices.Contains(items, val) {
		return items
	}
	items = append(items, val)
	if len(items) > maxTrackedFiles {
		items = items[len(items)-maxTrackedFiles:]
	}
	return items
}

func recordWorkspaceWrite(resolvedTarget string, st ConversationState, store *StateStore, conversationID string) {
	if slices.Contains(st.CreatedFiles, resolvedTarget) ||
		slices.Contains(st.AgentModifiedCleanFiles, resolvedTarget) {
		return
	}
	if _, err := os.Lstat(resolvedTarget); os.IsNotExist(err) {
		st.CreatedFiles = appendCapped(st.CreatedFiles, resolvedTarget)
		store.Save(conversationID, st)
	} else if err == nil && isGitCleanTracked(resolvedTarget) {
		st.AgentModifiedCleanFiles = appendCapped(st.AgentModifiedCleanFiles, resolvedTarget)
		store.Save(conversationID, st)
	}
}

func isFileSafeToDelete(resolved string, st ConversationState) bool {
	if slices.Contains(st.CreatedFiles, resolved) {
		return true
	}
	if isGitCleanTracked(resolved) {
		return true
	}
	return slices.Contains(st.AgentModifiedCleanFiles, resolved) && isGitTracked(resolved)
}

func isDirSafeToDelete(resolved string, st ConversationState) bool {
	if isGitCleanTracked(resolved) {
		return true
	}
	count := 0
	safe := true
	_ = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			safe = false
			return fs.SkipAll
		}
		if d.IsDir() {
			return nil
		}
		count++
		if count > maxDirWalkFiles {
			safe = false
			return fs.SkipAll
		}
		if !isFileSafeToDelete(safeRealpath(p), st) {
			safe = false
			return fs.SkipAll
		}
		return nil
	})
	return safe
}

func extractCdTarget(args []string) (string, bool) {
	endOpts := false
	for _, arg := range args {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "-") && arg != "-" {
			continue
		}
		return arg, true
	}
	return "", false
}

func checkFileDeletions(segments [][]string, st ConversationState, workspaces []string, cwd string) string {
	effectiveCwd := cwd
	ambiguousCwd := false

	for _, rawSeg := range segments {
		argv := unwrapCommand(rawSeg)
		if len(argv) == 0 {
			continue
		}
		cmd := filepath.Base(argv[0])
		if cmd == "cd" {
			dest, hasDest := extractCdTarget(argv[1:])
			if !hasDest {
				if home, err := os.UserHomeDir(); err == nil {
					effectiveCwd = home
				}
				ambiguousCwd = false
			} else if dest == "-" {
				ambiguousCwd = true
			} else {
				effectiveCwd = resolveTargetPath(dest, effectiveCwd)
				ambiguousCwd = false
			}
			continue
		}
		if _, ok := deleteCommands[cmd]; !ok {
			continue
		}
		var targets []string
		endOpts := false
		for _, arg := range argv[1:] {
			if !endOpts && arg == "--" {
				endOpts = true
				continue
			}
			if !endOpts && strings.HasPrefix(arg, "-") {
				continue
			}
			targets = append(targets, arg)
		}

		for _, rawTarget := range targets {
			if strings.ContainsAny(rawTarget, "*?[") {
				return "wildcard deletion requires confirmation (" + rawTarget + ")"
			}
			if ambiguousCwd && !filepath.IsAbs(expandHome(rawTarget)) {
				return "deletion after ambiguous cd (" + rawTarget + ")"
			}
			resolved := resolveTargetPath(rawTarget, effectiveCwd)
			inWS := isWithinWorkspaces(rawTarget, workspaces, effectiveCwd)
			if !inWS {
				if isTempChild(resolved) {
					continue
				}
				if len(workspaces) > 0 {
					return "deletion outside workspace (" + rawTarget + ")"
				}
			}
			if isWorkspaceRoot(resolved, workspaces) {
				return "cannot delete workspace root (" + rawTarget + ")"
			}
			info, err := os.Lstat(resolved)
			if err != nil {
				continue
			}
			if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				if !isDirSafeToDelete(resolved, st) {
					return "directory has uncommitted or non-agent-created files (" + rawTarget + ")"
				}
			} else if !isFileSafeToDelete(resolved, st) {
				return "uncommitted or non-agent-created file (" + rawTarget + ")"
			}
		}
	}
	return ""
}
