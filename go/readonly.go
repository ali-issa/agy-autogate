package main

import (
	"slices"
	"strings"
)

const maxCommandChars = 65536

type ReadonlyConfig struct {
	Enabled          bool
	SimpleCommands   map[string]struct{}
	GitSubcommands   map[string]struct{}
	GitReadonlyExact map[string]struct{}
	VersionCommands  map[string]struct{}
	AllowRg          bool
	AllowFd          bool
}

var (
	gitDeniedFlags = []string{
		"--output",
		"--no-index",
		"--ext-diff",
		"--textconv",
		"--exec-path",
		"--git-dir",
		"--work-tree",
		"--config-env",
		"--pager",
	}
	rgDeniedLongFlags = []string{
		"--pre",
		"--pre-glob",
		"--hidden",
		"--no-ignore",
		"--no-ignore-dot",
		"--no-ignore-vcs",
		"--no-ignore-parent",
		"--no-ignore-global",
		"--no-ignore-files",
		"--unrestricted",
		"--ignore-file",
		"--file",
	}
	fdDeniedLongFlags = []string{
		"--exec",
		"--exec-batch",
		"--list-details",
		"--hidden",
		"--no-ignore",
		"--no-ignore-vcs",
		"--no-ignore-parent",
		"--unrestricted",
		"--ignore-file",
		"--search-path",
		"--base-directory",
	}
	wcSafeFlags = map[string]struct{}{
		"-l": {}, "-w": {}, "-c": {}, "-m": {}, "-L": {},
		"--lines": {}, "--words": {}, "--bytes": {}, "--chars": {},
	}
	uniqSafeFlags = map[string]struct{}{
		"-c": {}, "-d": {}, "-u": {}, "-i": {},
		"--count": {}, "--repeated": {}, "--unique": {}, "--ignore-case": {},
	}
	sortSafeFlags = map[string]struct{}{
		"-r": {}, "-n": {}, "-u": {}, "-f": {}, "-V": {}, "-h": {},
		"-b": {}, "-i": {}, "-d": {}, "-M": {}, "-R": {},
		"--reverse": {}, "--numeric-sort": {}, "--unique": {},
		"--ignore-case": {}, "--version-sort": {}, "--human-numeric-sort": {},
	}
	trSafeFlags = map[string]struct{}{
		"-d": {}, "-s": {}, "-c": {}, "-C": {},
	}
)

func isForbiddenShellRune(r rune) bool {
	if (r < 0x20 && r != '\t') || r == 0x7f {
		return true
	}
	// Reject Unicode whitespace and invisible formatting characters that create parser differentials.
	return r == 0x00a0 ||
		r == 0x1680 ||
		(r >= 0x2000 && r <= 0x200f) ||
		(r >= 0x2028 && r <= 0x202f) ||
		r == 0x205f ||
		r == 0x2060 ||
		r == 0x3000 ||
		r == 0xfeff
}

func isRedirBoundary(cmdline string, pos int) bool {
	return pos >= len(cmdline) || cmdline[pos] == ' ' || cmdline[pos] == '\t' || cmdline[pos] == '|'
}

func consumeSafeRedirect(cmdline string, pos int, fdBuf string) (int, bool) {
	ch := cmdline[pos]
	if ch == '>' {
		if fdBuf == "2" && strings.HasPrefix(cmdline[pos:], ">&1") && isRedirBoundary(cmdline, pos+3) {
			return pos + 3, true
		}
		if fdBuf != "" && fdBuf != "0" && fdBuf != "1" && fdBuf != "2" {
			return 0, false
		}
		j := pos + 1
		for j < len(cmdline) && (cmdline[j] == ' ' || cmdline[j] == '\t') {
			j++
		}
		if strings.HasPrefix(cmdline[j:], "/dev/null") && isRedirBoundary(cmdline, j+9) {
			return j + 9, true
		}
		return 0, false
	}
	if ch == '<' && fdBuf == "" {
		j := pos + 1
		for j < len(cmdline) && (cmdline[j] == ' ' || cmdline[j] == '\t') {
			j++
		}
		if strings.HasPrefix(cmdline[j:], "/dev/null") && isRedirBoundary(cmdline, j+9) {
			return j + 9, true
		}
	}
	return 0, false
}

func tokenizePipeline(cmdline string) ([][]string, bool) {
	if len(cmdline) > maxCommandChars {
		return nil, false
	}
	for _, r := range cmdline {
		if isForbiddenShellRune(r) {
			return nil, false
		}
	}

	var segments [][]string
	var current []string
	var buf strings.Builder
	hasToken := false
	var quote byte

	for i := 0; i < len(cmdline); {
		ch := cmdline[i]
		switch quote {
		case 0:
			if strings.IndexByte(";&(){}`$#\n\r", ch) >= 0 {
				return nil, false
			}
			if ch == '>' || ch == '<' {
				nextPos, ok := consumeSafeRedirect(cmdline, i, buf.String())
				if !ok {
					return nil, false
				}
				buf.Reset()
				hasToken = false
				i = nextPos
				continue
			}
			if ch == '|' {
				if i+1 < len(cmdline) && (cmdline[i+1] == '|' || cmdline[i+1] == '&') {
					return nil, false
				}
				if hasToken {
					current = append(current, buf.String())
					buf.Reset()
					hasToken = false
				}
				if len(current) == 0 {
					return nil, false
				}
				segments = append(segments, current)
				current = nil
				i++
				continue
			}
			if ch == ' ' || ch == '\t' {
				if hasToken {
					current = append(current, buf.String())
					buf.Reset()
					hasToken = false
				}
				i++
				continue
			}
			if ch == '\'' || ch == '"' {
				quote = ch
				hasToken = true
				i++
				continue
			}
			if ch == '\\' {
				if i+1 >= len(cmdline) {
					return nil, false
				}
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
			if strings.IndexByte("$`\n\r", ch) >= 0 {
				return nil, false
			}
			if ch == '"' {
				quote = 0
				i++
			} else if ch == '\\' {
				if i+1 >= len(cmdline) {
					return nil, false
				}
				buf.WriteByte(cmdline[i+1])
				i += 2
			} else {
				buf.WriteByte(ch)
				i++
			}
		}
	}

	if quote != 0 {
		return nil, false
	}
	if hasToken {
		current = append(current, buf.String())
	}
	if len(current) == 0 {
		return nil, false
	}
	segments = append(segments, current)
	return segments, true
}

func matchesFlagPrefix(arg string, prefixes []string) bool {
	for _, p := range prefixes {
		if arg == p || strings.HasPrefix(arg, p+"=") {
			return true
		}
	}
	return false
}

func looksLikeExternalPath(arg string) bool {
	if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "~") {
		return true
	}
	return slices.Contains(strings.Split(strings.ReplaceAll(arg, `\`, "/"), "/"), "..")
}

func cwdAllowed(workspaces []string, cwd string) bool {
	if len(workspaces) == 0 {
		return true
	}
	return cwd != "" && isWithinWorkspaces(cwd, workspaces, cwd)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isSafeGit(args []string, cfg Config, workspaces []string, cwd string) bool {
	if len(args) == 0 || !cwdAllowed(workspaces, cwd) {
		return false
	}
	if _, ok := cfg.Readonly.GitReadonlyExact[strings.Join(args, "\x00")]; ok {
		return true
	}
	if _, ok := cfg.Readonly.GitSubcommands[args[0]]; !ok {
		return false
	}
	for _, arg := range args[1:] {
		if matchesFlagPrefix(arg, gitDeniedFlags) {
			return false
		}
		// `-o` writes output files; `-O` reads an arbitrary orderfile path.
		if (strings.HasPrefix(arg, "-o") || strings.HasPrefix(arg, "-O")) && !strings.HasPrefix(arg, "--") {
			return false
		}
		// Block rev:path specs targeting sensitive files (e.g. `git show HEAD:.env`).
		if _, after, found := strings.Cut(arg, ":"); found {
			if isBlockedFile(after, cwd, cfg.BlockedBasenames) {
				return false
			}
		}
	}
	return true
}

func isSafeRg(args []string, workspaces []string, cwd string) bool {
	if !cwdAllowed(workspaces, cwd) {
		return false
	}
	for _, arg := range args {
		if matchesFlagPrefix(arg, rgDeniedLongFlags) {
			return false
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 1 {
			if strings.ContainsAny(arg[1:], ".uf") {
				return false
			}
			continue
		}
		if len(workspaces) > 0 && looksLikeExternalPath(arg) {
			if !isWithinWorkspaces(arg, workspaces, cwd) {
				return false
			}
		}
	}
	return true
}

func isSafeFd(args []string, workspaces []string, cwd string) bool {
	if !cwdAllowed(workspaces, cwd) {
		return false
	}
	for _, arg := range args {
		if matchesFlagPrefix(arg, fdDeniedLongFlags) {
			return false
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 1 {
			// Exclude -x/-X (exec), -l (shells out to ls), and -H/-I/-u (exposes dotfiles/.env).
			if strings.ContainsAny(arg[1:], "xXlHIu") {
				return false
			}
			continue
		}
		if len(workspaces) > 0 && looksLikeExternalPath(arg) {
			if !isWithinWorkspaces(arg, workspaces, cwd) {
				return false
			}
		}
	}
	return true
}

func isSafeHeadTail(args []string) bool {
	for i := 0; i < len(args); {
		arg := args[i]
		switch {
		case arg == "-n" || arg == "-c":
			if i+1 >= len(args) || !isDigits(args[i+1]) {
				return false
			}
			i += 2
		case (strings.HasPrefix(arg, "-n") || strings.HasPrefix(arg, "-c")) && isDigits(arg[2:]):
			i++
		case strings.HasPrefix(arg, "-") && len(arg) > 1 && isDigits(arg[1:]):
			i++
		default:
			return false
		}
	}
	return true
}

func isSafeSort(args []string) bool {
	for i := 0; i < len(args); {
		arg := args[i]
		if _, ok := sortSafeFlags[arg]; ok {
			i++
			continue
		}
		if arg == "-k" || arg == "-t" {
			if i+1 >= len(args) {
				return false
			}
			i += 2
			continue
		}
		if (strings.HasPrefix(arg, "-k") || strings.HasPrefix(arg, "-t")) && len(arg) > 2 {
			i++
			continue
		}
		return false
	}
	return true
}

func isSafeCut(args []string) bool {
	for i := 0; i < len(args); {
		arg := args[i]
		if arg == "-s" || arg == "--only-delimited" {
			i++
			continue
		}
		if arg == "-d" || arg == "-f" || arg == "-c" || arg == "-b" {
			if i+1 >= len(args) {
				return false
			}
			i += 2
			continue
		}
		if len(arg) > 2 && (arg[:2] == "-d" || arg[:2] == "-f" || arg[:2] == "-c" || arg[:2] == "-b") {
			i++
			continue
		}
		return false
	}
	return true
}

func isSafeTr(args []string) bool {
	nonFlags := 0
	for _, arg := range args {
		if _, ok := trSafeFlags[arg]; ok {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			return false
		}
		nonFlags++
		if nonFlags > 2 {
			return false
		}
	}
	return nonFlags >= 1
}

func isSafePipeFilter(cmd string, args []string) bool {
	// Downstream filters must operate on stdin only so commands like `uniq in out` cannot write files.
	switch cmd {
	case "wc":
		for _, a := range args {
			if _, ok := wcSafeFlags[a]; !ok {
				return false
			}
		}
		return true
	case "uniq":
		for _, a := range args {
			if _, ok := uniqSafeFlags[a]; !ok {
				return false
			}
		}
		return true
	case "head", "tail":
		return isSafeHeadTail(args)
	case "sort":
		return isSafeSort(args)
	case "cut":
		return isSafeCut(args)
	case "tr":
		return isSafeTr(args)
	default:
		return false
	}
}

func isSafeSegment(argv []string, index int, cfg Config, workspaces []string, cwd string) bool {
	cmd := argv[0]
	args := argv[1:]
	if strings.ContainsAny(cmd, `/\`) || strings.HasPrefix(cmd, "=") {
		return false
	}
	for _, arg := range args {
		if isBlockedFile(arg, cwd, cfg.BlockedBasenames) {
			return false
		}
	}

	if _, ok := cfg.Readonly.VersionCommands[cmd]; ok {
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-V") {
			return true
		}
		if cmd == "go" && len(args) == 1 && args[0] == "version" {
			return true
		}
	}

	if _, ok := cfg.Readonly.SimpleCommands[cmd]; ok {
		if cmd == "ls" && len(workspaces) > 0 {
			var pathArgs []string
			for _, a := range args {
				if !strings.HasPrefix(a, "-") {
					pathArgs = append(pathArgs, a)
				}
			}
			if len(pathArgs) == 0 {
				return cwdAllowed(workspaces, cwd)
			}
			for _, p := range pathArgs {
				if !isWithinWorkspaces(p, workspaces, cwd) {
					return false
				}
			}
			return true
		}
		return true
	}

	if cmd == "git" {
		return isSafeGit(args, cfg, workspaces, cwd)
	}
	if cmd == "rg" && cfg.Readonly.AllowRg {
		return isSafeRg(args, workspaces, cwd)
	}
	if (cmd == "fd" || cmd == "fdfind") && cfg.Readonly.AllowFd {
		return isSafeFd(args, workspaces, cwd)
	}
	if index > 0 {
		return isSafePipeFilter(cmd, args)
	}
	return false
}

func isSafeReadonlyCommand(cmdline string, cfg Config, workspaces []string, cwd string) bool {
	if !cfg.Readonly.Enabled || strings.TrimSpace(cmdline) == "" {
		return false
	}
	segments, ok := tokenizePipeline(cmdline)
	if !ok {
		return false
	}
	for idx, seg := range segments {
		if !isSafeSegment(seg, idx, cfg, workspaces, cwd) {
			return false
		}
	}
	return true
}
