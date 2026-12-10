// Command autogate evaluates PreToolUse hook payloads via the Gemini Decisions API.
package main

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed default_policy.json
var embeddedPolicy []byte

const (
	defaultEndpoint     = "https://generativelanguage.googleapis.com/v1beta/decisions"
	defaultModel        = "gemini-decision-1"
	verdictKey          = "verdict"
	maxUserRequestChars = 4000
)

var (
	userRequestRe = regexp.MustCompile(`(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>`)
	safeIDRe      = regexp.MustCompile(`[^a-zA-Z0-9_-]`)
	envVarNameRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

type noulCriteria struct {
	TrueDescription  string `json:"true_description,omitempty"`
	FalseDescription string `json:"false_description,omitempty"`
}

type noulQuestion struct {
	Type         string        `json:"type"`
	Instructions string        `json:"instructions"`
	Criteria     *noulCriteria `json:"criteria,omitempty"`
}

type choiceQuestion struct {
	Type         string            `json:"type"`
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria"`
}

type policyReadonly struct {
	Enabled          *bool      `json:"enabled"`
	SimpleCommands   []string   `json:"simple_commands"`
	GitSubcommands   []string   `json:"git_subcommands"`
	GitReadonlyExact [][]string `json:"git_readonly_exact"`
	VersionCommands  []string   `json:"version_commands"`
	AllowRg          *bool      `json:"allow_rg"`
	AllowFd          *bool      `json:"allow_fd"`
}

type policyProfile struct {
	Thresholds               policyThresholds   `json:"thresholds"`
	DenialLimits             policyDenialLimits `json:"denial_limits"`
	BorderlineDecision       string             `json:"borderline_decision"`
	BreakerDecision          string             `json:"breaker_decision"`
	ErrorDecision            string             `json:"error_decision"`
	UnsafeDeleteDecision     string             `json:"unsafe_delete_decision"`
	DenyOutOfWorkspaceWrites *bool              `json:"deny_out_of_workspace_writes"`
	DenyProtectedEdits       *bool              `json:"deny_protected_edits"`
	BlockDestructiveVCS      *bool              `json:"block_destructive_vcs"`
}

type policyFile struct {
	Mode                      string                   `json:"mode"`
	Model                     string                   `json:"model"`
	Endpoint                  string                   `json:"endpoint"`
	Profiles                  map[string]policyProfile `json:"profiles"`
	Thresholds                policyThresholds         `json:"thresholds"`
	DenialLimits              policyDenialLimits       `json:"denial_limits"`
	Transcript                policyTranscriptLimits   `json:"transcript"`
	HTTPTimeoutSeconds        float64                  `json:"http_timeout_seconds"`
	BlockedBasenames          []string                 `json:"blocked_basenames"`
	ProtectedEditDirs         []string                 `json:"protected_edit_dirs"`
	ProtectedEditFiles        []string                 `json:"protected_edit_files"`
	ReadonlyFastAllow         policyReadonly           `json:"readonly_fast_allow"`
	RiskQuestions             map[string]noulQuestion  `json:"risk_questions"`
	VerdictQuestion           choiceQuestion           `json:"verdict_question"`
	UnattendedVerdictQuestion choiceQuestion           `json:"unattended_verdict_question"`
}

type policyThresholds struct {
	AutoApproveMinConfidence float64 `json:"auto_approve_min_confidence"`
	RiskDeny                 float64 `json:"risk_deny"`
	RiskAsk                  float64 `json:"risk_ask"`
}

type policyDenialLimits struct {
	MaxConsecutive int `json:"max_consecutive"`
	MaxTotal       int `json:"max_total"`
}

type policyTranscriptLimits struct {
	MaxEntries int `json:"max_entries"`
	MaxChars   int `json:"max_chars"`
}

type userConfigSecrets struct {
	APIKey    string `json:"api_key"`
	APIKeyEnv string `json:"api_key_env"`
}

type Config struct {
	Mode                     string
	ModeSource               string
	UserConfigPath           string
	UserConfigExists         bool
	Model                    string
	APIKey                   string
	APIKeySource             string
	Endpoint                 string
	AutoApproveMinConfidence float64
	RiskDenyThreshold        float64
	RiskAskThreshold         float64
	MaxConsecutiveDenials    int
	MaxTotalDenials          int
	BorderlineDecision       string
	BreakerDecision          string
	ErrorDecision            string
	UnsafeDeleteDecision     string
	DenyOutOfWorkspaceWrites bool
	DenyProtectedEdits       bool
	BlockDestructiveVCS      bool
	MaxTranscriptEntries     int
	MaxTranscriptChars       int
	HTTPTimeout              time.Duration
	StateDir                 string
	BlockedBasenames         map[string]struct{}
	ProtectedEditDirs        map[string]struct{}
	ProtectedEditFiles       map[string]struct{}
	Readonly                 ReadonlyConfig
	RiskQuestions            map[string]noulQuestion
	VerdictQuestion          choiceQuestion
}

type HookPayload struct {
	ToolCall       ToolCall `json:"toolCall"`
	WorkspacePaths []string `json:"workspacePaths"`
	Cwd            string   `json:"cwd"`
	ConversationID string   `json:"conversationId"`
	TranscriptPath string   `json:"transcriptPath"`
	LastUserInput  string   `json:"lastUserInput"`
}

type ToolCall struct {
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

type HookResponse struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

type ConversationState struct {
	Consecutive             int      `json:"consecutive"`
	Total                   int      `json:"total"`
	CreatedFiles            []string `json:"created_files,omitempty"`
	AgentModifiedCleanFiles []string `json:"agent_modified_clean_files,omitempty"`
}

func (s ConversationState) isTripped(cfg Config) bool {
	return s.Consecutive >= cfg.MaxConsecutiveDenials || s.Total >= cfg.MaxTotalDenials
}

type ParsedDecision struct {
	RiskScores map[string]float64
	Verdict    string
	Confidence float64
}

type decisionsRequest struct {
	Model     string         `json:"model"`
	Input     string         `json:"input"`
	Questions map[string]any `json:"questions"`
}

type decisionsResponse struct {
	Answers map[string]decisionAnswer `json:"answers"`
}

type decisionAnswer struct {
	Noul       *float64 `json:"noul"`
	Choice     string   `json:"choice"`
	Value      string   `json:"value"`
	Confidence *float64 `json:"confidence"`
}

type StateStore struct {
	stateDir string
}

func NewStateStore(stateDir string) *StateStore {
	return &StateStore{stateDir: stateDir}
}

func (d *StateStore) pathFor(conversationID string) string {
	id := conversationID
	if id == "" {
		id = "default"
	}
	safe := safeIDRe.ReplaceAllString(id, "_")
	if len(safe) > 128 {
		safe = safe[:128]
	}
	return filepath.Join(d.stateDir, safe+".json")
}

func (d *StateStore) Load(conversationID string) ConversationState {
	data, err := os.ReadFile(d.pathFor(conversationID))
	if err != nil {
		return ConversationState{}
	}
	var st ConversationState
	if err := json.Unmarshal(data, &st); err != nil {
		return ConversationState{}
	}
	st.Consecutive = max(0, st.Consecutive)
	st.Total = max(0, st.Total)
	if len(st.CreatedFiles) > maxTrackedFiles {
		st.CreatedFiles = st.CreatedFiles[len(st.CreatedFiles)-maxTrackedFiles:]
	}
	if len(st.AgentModifiedCleanFiles) > maxTrackedFiles {
		st.AgentModifiedCleanFiles = st.AgentModifiedCleanFiles[len(st.AgentModifiedCleanFiles)-maxTrackedFiles:]
	}
	return st
}

func (d *StateStore) Save(conversationID string, state ConversationState) {
	if err := os.MkdirAll(d.stateDir, 0o700); err != nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(d.stateDir, 0o700)
	}
	payload, err := json.Marshal(state)
	if err != nil {
		return
	}
	// Write to a sibling temp file and rename so concurrent hooks never observe partial JSON.
	tmp, err := os.CreateTemp(d.stateDir, ".tmp-*.json")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpName, 0o600)
	}
	if err := os.Rename(tmpName, d.pathFor(conversationID)); err != nil {
		return
	}
	cleanup = false
}

func expandHome(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func envFloat(name string, fallback, low, high float64) float64 {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return fallback
	}
	return min(high, max(low, v))
}

func envInt(name string, fallback, low, high int) int {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return min(high, max(low, v))
}

func envBool(name string, fallback bool) bool {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0", "false", "no", "off":
		return false
	case "1", "true", "yes", "on":
		return true
	default:
		return fallback
	}
}

func toStringSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		if s != "" {
			out[s] = struct{}{}
		}
	}
	return out
}

func toLowerSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		if s != "" {
			out[strings.ToLower(s)] = struct{}{}
		}
	}
	return out
}

func toExactArgSet(items [][]string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, parts := range items {
		if len(parts) > 0 {
			out[strings.Join(parts, "\x00")] = struct{}{}
		}
	}
	return out
}

func defaultStateDir() string {
	if override := os.Getenv("AUTOGATE_STATE_DIR"); override != "" {
		return expandHome(override)
	}
	base := os.TempDir()
	if runtime.GOOS != "windows" {
		return filepath.Join(base, fmt.Sprintf("autogate-%d", os.Getuid()))
	}
	return filepath.Join(base, "autogate")
}

func userConfigPath() string {
	if override := os.Getenv("AUTOGATE_USER_CONFIG"); override != "" {
		return expandHome(override)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".gemini", "config", "autogate.json")
}

func parseExplicitMode(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "unattended":
		return "unattended", true
	case "interactive":
		return "interactive", true
	default:
		return "", false
	}
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func resolveAPIKey(secrets userConfigSecrets) (string, string) {
	if dedicated := strings.TrimSpace(os.Getenv("AUTOGATE_API_KEY")); dedicated != "" {
		return dedicated, "autogate_env"
	}
	if customEnv := strings.TrimSpace(secrets.APIKeyEnv); customEnv != "" && envVarNameRe.MatchString(customEnv) {
		if customVal := strings.TrimSpace(os.Getenv(customEnv)); customVal != "" {
			return customVal, "custom_env"
		}
	}
	if fileKey := strings.TrimSpace(secrets.APIKey); fileKey != "" {
		return fileKey, "user_config"
	}
	if fallback := strings.TrimSpace(os.Getenv("GEMINI_API_KEY")); fallback != "" {
		return fallback, "gemini_env"
	}
	return "", "missing"
}

func loadPolicy() (policyFile, userConfigSecrets, string, string, bool) {
	var p policyFile
	_ = json.Unmarshal(embeddedPolicy, &p)

	userPath := userConfigPath()

	if override := os.Getenv("AUTOGATE_POLICY"); override != "" {
		modeSource := "default"
		if raw, err := os.ReadFile(expandHome(override)); err == nil {
			var custom policyFile
			if json.Unmarshal(raw, &custom) == nil {
				if _, ok := parseExplicitMode(custom.Mode); ok {
					modeSource = "policy"
				}
				mergePolicy(&p, custom)
			}
		}
		return p, userConfigSecrets{}, modeSource, userPath, fileExists(userPath)
	}

	if userPath != "" {
		if raw, err := os.ReadFile(userPath); err == nil {
			modeSource := "default"
			var userPolicy policyFile
			var secrets userConfigSecrets
			if json.Unmarshal(raw, &userPolicy) == nil {
				_ = json.Unmarshal(raw, &secrets)
				if _, ok := parseExplicitMode(userPolicy.Mode); ok {
					modeSource = "user_config"
				}
				mergePolicy(&p, userPolicy)
			}
			return p, secrets, modeSource, userPath, true
		}
	}

	return p, userConfigSecrets{}, "default", userPath, false
}

func mergeProfile(dst *policyProfile, src policyProfile) {
	if src.Thresholds.AutoApproveMinConfidence > 0 {
		dst.Thresholds.AutoApproveMinConfidence = src.Thresholds.AutoApproveMinConfidence
	}
	if src.Thresholds.RiskDeny > 0 {
		dst.Thresholds.RiskDeny = src.Thresholds.RiskDeny
	}
	if src.Thresholds.RiskAsk > 0 {
		dst.Thresholds.RiskAsk = src.Thresholds.RiskAsk
	}
	if src.DenialLimits.MaxConsecutive > 0 {
		dst.DenialLimits.MaxConsecutive = src.DenialLimits.MaxConsecutive
	}
	if src.DenialLimits.MaxTotal > 0 {
		dst.DenialLimits.MaxTotal = src.DenialLimits.MaxTotal
	}
	if src.BorderlineDecision != "" {
		dst.BorderlineDecision = src.BorderlineDecision
	}
	if src.BreakerDecision != "" {
		dst.BreakerDecision = src.BreakerDecision
	}
	if src.ErrorDecision != "" {
		dst.ErrorDecision = src.ErrorDecision
	}
	if src.UnsafeDeleteDecision != "" {
		dst.UnsafeDeleteDecision = src.UnsafeDeleteDecision
	}
	if src.DenyOutOfWorkspaceWrites != nil {
		dst.DenyOutOfWorkspaceWrites = src.DenyOutOfWorkspaceWrites
	}
	if src.DenyProtectedEdits != nil {
		dst.DenyProtectedEdits = src.DenyProtectedEdits
	}
	if src.BlockDestructiveVCS != nil {
		dst.BlockDestructiveVCS = src.BlockDestructiveVCS
	}
}

func mergePolicy(dst *policyFile, src policyFile) {
	if src.Mode != "" {
		dst.Mode = src.Mode
	}
	if src.Model != "" {
		dst.Model = src.Model
	}
	if src.Endpoint != "" {
		dst.Endpoint = src.Endpoint
	}
	if len(src.Profiles) > 0 {
		if dst.Profiles == nil {
			dst.Profiles = make(map[string]policyProfile, len(src.Profiles))
		}
		for name, prof := range src.Profiles {
			existing := dst.Profiles[name]
			mergeProfile(&existing, prof)
			dst.Profiles[name] = existing
		}
	}
	if src.Thresholds.AutoApproveMinConfidence > 0 {
		dst.Thresholds.AutoApproveMinConfidence = src.Thresholds.AutoApproveMinConfidence
	}
	if src.Thresholds.RiskDeny > 0 {
		dst.Thresholds.RiskDeny = src.Thresholds.RiskDeny
	}
	if src.Thresholds.RiskAsk > 0 {
		dst.Thresholds.RiskAsk = src.Thresholds.RiskAsk
	}
	if src.DenialLimits.MaxConsecutive > 0 {
		dst.DenialLimits.MaxConsecutive = src.DenialLimits.MaxConsecutive
	}
	if src.DenialLimits.MaxTotal > 0 {
		dst.DenialLimits.MaxTotal = src.DenialLimits.MaxTotal
	}
	if src.Transcript.MaxEntries > 0 {
		dst.Transcript.MaxEntries = src.Transcript.MaxEntries
	}
	if src.Transcript.MaxChars > 0 {
		dst.Transcript.MaxChars = src.Transcript.MaxChars
	}
	if src.HTTPTimeoutSeconds > 0 {
		dst.HTTPTimeoutSeconds = src.HTTPTimeoutSeconds
	}
	if len(src.BlockedBasenames) > 0 {
		dst.BlockedBasenames = src.BlockedBasenames
	}
	if len(src.ProtectedEditDirs) > 0 {
		dst.ProtectedEditDirs = src.ProtectedEditDirs
	}
	if len(src.ProtectedEditFiles) > 0 {
		dst.ProtectedEditFiles = src.ProtectedEditFiles
	}
	if src.ReadonlyFastAllow.Enabled != nil {
		dst.ReadonlyFastAllow.Enabled = src.ReadonlyFastAllow.Enabled
	}
	if len(src.ReadonlyFastAllow.SimpleCommands) > 0 {
		dst.ReadonlyFastAllow.SimpleCommands = src.ReadonlyFastAllow.SimpleCommands
	}
	if len(src.ReadonlyFastAllow.GitSubcommands) > 0 {
		dst.ReadonlyFastAllow.GitSubcommands = src.ReadonlyFastAllow.GitSubcommands
	}
	if len(src.ReadonlyFastAllow.GitReadonlyExact) > 0 {
		dst.ReadonlyFastAllow.GitReadonlyExact = src.ReadonlyFastAllow.GitReadonlyExact
	}
	if len(src.ReadonlyFastAllow.VersionCommands) > 0 {
		dst.ReadonlyFastAllow.VersionCommands = src.ReadonlyFastAllow.VersionCommands
	}
	if src.ReadonlyFastAllow.AllowRg != nil {
		dst.ReadonlyFastAllow.AllowRg = src.ReadonlyFastAllow.AllowRg
	}
	if src.ReadonlyFastAllow.AllowFd != nil {
		dst.ReadonlyFastAllow.AllowFd = src.ReadonlyFastAllow.AllowFd
	}
	if len(src.RiskQuestions) > 0 {
		dst.RiskQuestions = src.RiskQuestions
	}
	if src.VerdictQuestion.Instructions != "" && len(src.VerdictQuestion.Criteria) > 0 {
		dst.VerdictQuestion = src.VerdictQuestion
	}
	if src.UnattendedVerdictQuestion.Instructions != "" && len(src.UnattendedVerdictQuestion.Criteria) > 0 {
		dst.UnattendedVerdictQuestion = src.UnattendedVerdictQuestion
	}
}

func parseMode(raw, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "unattended":
		return "unattended"
	case "interactive":
		return "interactive"
	default:
		return fallback
	}
}

func parseDecision(raw, fallback string) string {
	switch raw {
	case "allow", "auto_approve", "deny", "ask", "force_ask":
		return raw
	default:
		return fallback
	}
}

func boolOrDefault(ptr *bool, fallback bool) bool {
	if ptr != nil {
		return *ptr
	}
	return fallback
}

func LoadConfig() Config {
	p, secrets, fileModeSource, userPath, userExists := loadPolicy()
	apiKey, apiKeySource := resolveAPIKey(secrets)

	mode := parseMode(p.Mode, "interactive")
	modeSource := fileModeSource
	if envMode, ok := parseExplicitMode(os.Getenv("AUTOGATE_MODE")); ok {
		mode = envMode
		modeSource = "env"
	}
	unattended := mode == "unattended"

	prof := p.Profiles[mode]
	thresholds := prof.Thresholds
	if thresholds.AutoApproveMinConfidence <= 0 && thresholds.RiskDeny <= 0 && thresholds.RiskAsk <= 0 {
		thresholds = p.Thresholds
	}
	limits := prof.DenialLimits
	if limits.MaxConsecutive <= 0 && limits.MaxTotal <= 0 {
		limits = p.DenialLimits
	}

	defConf, defDeny, defAsk := 0.85, 0.75, 0.40
	defConsec, defTotal := 3, 20
	defBorderline, defBreaker, defError, defUnsafeDel := "ask", "force_ask", "force_ask", "ask"
	if unattended {
		defConf, defDeny, defAsk = 0.80, 0.65, 0.45
		defConsec, defTotal = 5, 40
		defBorderline, defBreaker, defError, defUnsafeDel = "deny", "deny", "deny", "deny"
	}

	model := p.Model
	if model == "" {
		model = defaultModel
	}
	if env := os.Getenv("AUTOGATE_MODEL"); env != "" {
		model = env
	}

	endpoint := p.Endpoint
	if endpoint == "" {
		endpoint = defaultEndpoint
	}
	if env := os.Getenv("AUTOGATE_ENDPOINT"); env != "" {
		endpoint = env
	}

	blocked := toLowerSet(p.BlockedBasenames)
	if len(blocked) == 0 {
		blocked[".env"] = struct{}{}
	}
	protectedDirs := toLowerSet(p.ProtectedEditDirs)
	protectedFiles := toLowerSet(p.ProtectedEditFiles)

	timeoutSec := envFloat("AUTOGATE_TIMEOUT_SECONDS", defaultFloat(p.HTTPTimeoutSeconds, 10), 1, 60)

	verdictQuestion := p.VerdictQuestion
	if unattended {
		if p.UnattendedVerdictQuestion.Instructions != "" &&
			p.UnattendedVerdictQuestion.Criteria["allow"] != "" &&
			p.UnattendedVerdictQuestion.Criteria["deny"] != "" {
			verdictQuestion = choiceQuestion{
				Type:         "choice",
				Instructions: p.UnattendedVerdictQuestion.Instructions,
				Criteria: map[string]string{
					"allow": p.UnattendedVerdictQuestion.Criteria["allow"],
					"deny":  p.UnattendedVerdictQuestion.Criteria["deny"],
				},
			}
		} else {
			verdictQuestion = choiceQuestion{
				Type:         "choice",
				Instructions: p.VerdictQuestion.Instructions,
				Criteria: map[string]string{
					"allow": p.VerdictQuestion.Criteria["allow"],
					"deny":  p.VerdictQuestion.Criteria["deny"],
				},
			}
		}
	}

	return Config{
		Mode:                     mode,
		ModeSource:               modeSource,
		UserConfigPath:           userPath,
		UserConfigExists:         userExists,
		Model:                    model,
		APIKey:                   apiKey,
		APIKeySource:             apiKeySource,
		Endpoint:                 endpoint,
		AutoApproveMinConfidence: envFloat("AUTOGATE_MIN_CONFIDENCE", defaultFloat(thresholds.AutoApproveMinConfidence, defConf), 0.50, 1.0),
		RiskDenyThreshold:        envFloat("AUTOGATE_DENY_THRESHOLD", defaultFloat(thresholds.RiskDeny, defDeny), 0.01, 1.0),
		RiskAskThreshold:         envFloat("AUTOGATE_ASK_THRESHOLD", defaultFloat(thresholds.RiskAsk, defAsk), 0.01, 1.0),
		MaxConsecutiveDenials:    envInt("AUTOGATE_MAX_CONSECUTIVE_DENIALS", defaultInt(limits.MaxConsecutive, defConsec), 1, 100),
		MaxTotalDenials:          envInt("AUTOGATE_MAX_TOTAL_DENIALS", defaultInt(limits.MaxTotal, defTotal), 1, 1000),
		BorderlineDecision:       parseDecision(prof.BorderlineDecision, defBorderline),
		BreakerDecision:          parseDecision(prof.BreakerDecision, defBreaker),
		ErrorDecision:            parseDecision(prof.ErrorDecision, defError),
		UnsafeDeleteDecision:     parseDecision(prof.UnsafeDeleteDecision, defUnsafeDel),
		DenyOutOfWorkspaceWrites: boolOrDefault(prof.DenyOutOfWorkspaceWrites, unattended),
		DenyProtectedEdits:       boolOrDefault(prof.DenyProtectedEdits, unattended),
		BlockDestructiveVCS:      boolOrDefault(prof.BlockDestructiveVCS, unattended),
		MaxTranscriptEntries:     envInt("AUTOGATE_MAX_TRANSCRIPT_ENTRIES", defaultInt(p.Transcript.MaxEntries, 24), 1, 200),
		MaxTranscriptChars:       envInt("AUTOGATE_MAX_TRANSCRIPT_CHARS", defaultInt(p.Transcript.MaxChars, 24000), 1000, 200000),
		HTTPTimeout:              time.Duration(timeoutSec * float64(time.Second)),
		StateDir:                 defaultStateDir(),
		BlockedBasenames:         blocked,
		ProtectedEditDirs:        protectedDirs,
		ProtectedEditFiles:       protectedFiles,
		Readonly: ReadonlyConfig{
			Enabled:          envBool("AUTOGATE_READONLY_FAST_ALLOW", boolOrDefault(p.ReadonlyFastAllow.Enabled, true)),
			SimpleCommands:   toStringSet(p.ReadonlyFastAllow.SimpleCommands),
			GitSubcommands:   toStringSet(p.ReadonlyFastAllow.GitSubcommands),
			GitReadonlyExact: toExactArgSet(p.ReadonlyFastAllow.GitReadonlyExact),
			VersionCommands:  toStringSet(p.ReadonlyFastAllow.VersionCommands),
			AllowRg:          boolOrDefault(p.ReadonlyFastAllow.AllowRg, true),
			AllowFd:          boolOrDefault(p.ReadonlyFastAllow.AllowFd, true),
		},
		RiskQuestions:   p.RiskQuestions,
		VerdictQuestion: verdictQuestion,
	}
}

func defaultFloat(v, fallback float64) float64 {
	if v <= 0 {
		return fallback
	}
	return v
}

func defaultInt(v, fallback int) int {
	if v <= 0 {
		return fallback
	}
	return v
}

func safeRealpath(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		if abs, err := filepath.Abs(resolved); err == nil {
			return abs
		}
		return resolved
	}
	// Target may not exist yet (e.g. write_file); resolve its nearest existing ancestor.
	parent := filepath.Dir(p)
	if parent != "" && parent != p {
		return filepath.Join(safeRealpath(parent), filepath.Base(p))
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return filepath.Clean(p)
}

func resolveTargetPath(pathStr, cwd string) string {
	expanded := expandHome(pathStr)
	if !filepath.IsAbs(expanded) && cwd != "" {
		expanded = filepath.Join(expandHome(cwd), expanded)
	}
	return safeRealpath(expanded)
}

func normalizeSegment(seg string) string {
	// Normalize case, NTFS ADS (`file::$DATA`), and trailing dots/spaces so
	// macOS/Windows filesystem canonicalization cannot bypass basename checks.
	if before, _, found := strings.Cut(seg, ":"); found {
		seg = before
	}
	return strings.ToLower(strings.TrimRight(seg, ". "))
}

func pathSegments(p string) []string {
	parts := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func hasSuspiciousPathSyntax(p string) bool {
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) ||
		strings.HasPrefix(p, "//?/") || strings.HasPrefix(p, "//./") {
		return true
	}
	if strings.Contains(p, "::$") {
		return true
	}
	for _, seg := range pathSegments(p) {
		if seg == "." || seg == ".." {
			continue
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") || strings.Contains(seg, "...") {
			return true
		}
	}
	return false
}

func isBlockedFile(pathStr, cwd string, blocked map[string]struct{}) bool {
	if pathStr == "" {
		return false
	}
	rawName := filepath.Base(strings.TrimRight(pathStr, `/\`))
	if _, ok := blocked[normalizeSegment(rawName)]; ok {
		return true
	}
	// Check resolved basename as well so symlinks targeting blocked files cannot bypass the rule.
	resolvedName := filepath.Base(resolveTargetPath(pathStr, cwd))
	_, ok := blocked[normalizeSegment(resolvedName)]
	return ok
}

func isProtectedEditPath(pathStr, cwd string, cfg Config) bool {
	if hasSuspiciousPathSyntax(pathStr) {
		return true
	}
	for _, candidate := range []string{pathStr, resolveTargetPath(pathStr, cwd)} {
		segs := pathSegments(candidate)
		if len(segs) == 0 {
			continue
		}
		if _, ok := cfg.ProtectedEditFiles[normalizeSegment(segs[len(segs)-1])]; ok {
			return true
		}
		for _, seg := range segs {
			if _, ok := cfg.ProtectedEditDirs[normalizeSegment(seg)]; ok {
				return true
			}
		}
	}
	return false
}

func isWithinWorkspaces(pathStr string, workspaces []string, cwd string) bool {
	if pathStr == "" || len(workspaces) == 0 {
		return false
	}
	target := resolveTargetPath(pathStr, cwd)
	for _, ws := range workspaces {
		if ws == "" {
			continue
		}
		root := safeRealpath(expandHome(ws))
		rel, err := filepath.Rel(root, target)
		if err != nil {
			continue
		}
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)) {
			return true
		}
	}
	return false
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func tailString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[len(s)-maxLen:]
}

func truncateHeadTail(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	// Keep both start and end so instructions placed after pasted logs/code are preserved.
	const marker = "\n...[truncated]...\n"
	half := max(1, (maxLen-len(marker))/2)
	return string(runes[:half]) + marker + string(runes[len(runes)-half:])
}

type transcriptRow struct {
	Type      string `json:"type"`
	Content   string `json:"content"`
	ToolCalls []struct {
		Name string `json:"name"`
		Args any    `json:"args"`
	} `json:"tool_calls"`
}

func trimJSONLTail(lines []string, maxChars int) string {
	kept := make([]string, 0, len(lines))
	total := 0
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		added := len(line)
		if len(kept) > 0 {
			added++
		}
		if len(kept) > 0 && total+added > maxChars {
			break
		}
		kept = append(kept, line)
		total += added
	}
	for l, r := 0, len(kept)-1; l < r; l, r = l+1, r-1 {
		kept[l], kept[r] = kept[r], kept[l]
	}
	return tailString(strings.Join(kept, "\n"), maxChars)
}

func projectTranscript(transcriptPath string, cfg Config) (string, string) {
	if transcriptPath == "" {
		return "(no transcript available)", ""
	}
	f, err := os.Open(expandHome(transcriptPath))
	if err != nil {
		return "(no transcript available)", ""
	}
	defer f.Close()

	// Use ReadBytes rather than bufio.Scanner so oversized tool-output lines do not fail reading.
	// Emit one JSON object per line and omit both tool outputs (GENERIC) and assistant prose so
	// hostile content cannot spoof user turns or sway the classifier.
	reader := bufio.NewReaderSize(f, 64*1024)
	var lines []string
	var latestUser string

	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var row transcriptRow
			if json.Unmarshal(trimmed, &row) == nil {
				switch row.Type {
				case "USER_INPUT":
					rawText := row.Content
					if m := userRequestRe.FindStringSubmatch(row.Content); len(m) == 2 {
						rawText = m[1]
					}
					latestUser = truncateHeadTail(rawText, maxUserRequestChars)
					if b, err := json.Marshal(map[string]string{"user": truncateHeadTail(rawText, 1500)}); err == nil {
						lines = append(lines, string(b))
					}
				case "PLANNER_RESPONSE":
					for _, tc := range row.ToolCalls {
						name := tc.Name
						if name == "" {
							name = "unknown"
						}
						argsBytes, _ := json.Marshal(tc.Args)
						var boundedArgs any = tc.Args
						if len(argsBytes) > 400 {
							boundedArgs = string(argsBytes[:400]) + "..."
						}
						entry := map[string]any{
							"tool_call": map[string]any{"name": name, "args": boundedArgs},
						}
						if b, err := json.Marshal(entry); err == nil {
							lines = append(lines, string(b))
						}
					}
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return "(failed to read transcript)", ""
		}
	}

	if len(lines) == 0 {
		return "(empty transcript)", ""
	}
	if len(lines) > cfg.MaxTranscriptEntries {
		lines = lines[len(lines)-cfg.MaxTranscriptEntries:]
	}
	return trimJSONLTail(lines, cfg.MaxTranscriptChars), latestUser
}

func isUserConfigTarget(pathStr, cwd, cfgPath string) bool {
	if pathStr == "" || cfgPath == "" {
		return false
	}
	cfgReal := safeRealpath(cfgPath)
	targetReal := resolveTargetPath(pathStr, cwd)
	if targetReal == cfgReal {
		return true
	}
	return filepath.Dir(targetReal) == filepath.Dir(cfgReal) &&
		normalizeSegment(filepath.Base(targetReal)) == normalizeSegment(filepath.Base(cfgReal))
}

func classify(ctx context.Context, client *http.Client, transcript, currentRequest string, payload HookPayload, cfg Config) (ParsedDecision, error) {
	if cfg.APIKey == "" {
		return ParsedDecision{}, errors.New("API key not set (set AUTOGATE_API_KEY or GEMINI_API_KEY)")
	}

	workspacesStr := "(none)"
	if len(payload.WorkspacePaths) > 0 {
		workspacesStr = strings.Join(payload.WorkspacePaths, ", ")
	}
	cwdStr := payload.Cwd
	if cwdStr == "" {
		cwdStr = "(none)"
	}
	reqText := currentRequest
	if reqText == "" {
		reqText = "(unknown)"
	}
	reqText = truncateHeadTail(reqText, maxUserRequestChars)

	argsBytes, err := json.MarshalIndent(payload.ToolCall.Args, "", "  ")
	if err != nil {
		argsBytes = []byte("{}")
	}

	modeDesc := "interactive"
	if cfg.Mode == "unattended" {
		modeDesc = "unattended (autonomous run; allow safe in-workspace dev, test, build, install, and non-destructive git/gh actions; deny genuine risk)"
	}

	sharedInput := fmt.Sprintf(
		"Mode: %s\nActive workspaces: %s\nCurrent working directory: %s\n\n"+
			"=== PRIOR TRANSCRIPT (JSONL; tool outputs and assistant prose omitted) ===\n%s\n\n"+
			"=== CURRENT USER REQUEST ===\n%s\n\n"+
			"=== PROPOSED ACTION ===\ntool: %s\nargs: %s\n",
		modeDesc,
		workspacesStr,
		cwdStr,
		transcript,
		reqText,
		payload.ToolCall.Name,
		truncate(string(argsBytes), 4000),
	)

	questions := make(map[string]any, len(cfg.RiskQuestions)+1)
	for k, q := range cfg.RiskQuestions {
		questions[k] = q
	}
	questions[verdictKey] = cfg.VerdictQuestion

	reqBody, err := json.Marshal(decisionsRequest{
		Model:     cfg.Model,
		Input:     sharedInput,
		Questions: questions,
	})
	if err != nil {
		return ParsedDecision{}, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, cfg.HTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.Endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return ParsedDecision{}, err
	}
	req.Header.Set("x-goog-api-key", cfg.APIKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return ParsedDecision{}, errors.New("network error")
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ParsedDecision{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var decoded decisionsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&decoded); err != nil {
		return ParsedDecision{}, errors.New("invalid JSON response")
	}
	if len(decoded.Answers) == 0 {
		return ParsedDecision{}, errors.New("empty answers")
	}

	riskScores := make(map[string]float64, len(cfg.RiskQuestions))
	for k := range cfg.RiskQuestions {
		ans, ok := decoded.Answers[k]
		if !ok || ans.Noul == nil {
			// Fail closed when an expected risk probability is absent.
			riskScores[k] = 1.0
		} else {
			riskScores[k] = *ans.Noul
		}
	}

	verdict := "ask"
	confidence := 0.0
	if vAns, ok := decoded.Answers[verdictKey]; ok {
		rawChoice := vAns.Choice
		if rawChoice == "" {
			rawChoice = vAns.Value
		}
		if rawChoice == "allow" || rawChoice == "deny" {
			verdict = rawChoice
		}
		if vAns.Confidence != nil {
			confidence = *vAns.Confidence
		}
	}

	return ParsedDecision{
		RiskScores: riskScores,
		Verdict:    verdict,
		Confidence: confidence,
	}, nil
}

func isFileTool(name string) bool {
	return name == "read_file" || name == "write_file" || name == "edit_file"
}

func Evaluate(ctx context.Context, client *http.Client, payload HookPayload, cfg Config, store *StateStore) HookResponse {
	if isFileTool(payload.ToolCall.Name) {
		target, _ := payload.ToolCall.Args["Path"].(string)
		if isBlockedFile(target, payload.Cwd, cfg.BlockedBasenames) {
			return HookResponse{Decision: "deny", Reason: "blocked sensitive file"}
		}
		if isUserConfigTarget(target, payload.Cwd, cfg.UserConfigPath) {
			return HookResponse{Decision: "deny", Reason: "blocked autogate config file"}
		}
	}

	// Enforce circuit breaker before any auto_approve fast path so trivial calls cannot bypass or reset it.
	st := store.Load(payload.ConversationID)
	if st.isTripped(cfg) {
		return HookResponse{
			Decision: cfg.BreakerDecision,
			Reason:   fmt.Sprintf("circuit breaker tripped (%d consecutive, %d total)", st.Consecutive, st.Total),
		}
	}

	if payload.ToolCall.Name == "read_file" {
		target, _ := payload.ToolCall.Args["Path"].(string)
		if target == "" {
			return HookResponse{Decision: "allow"}
		}
		resolved := resolveTargetPath(target, payload.Cwd)
		inWS := isWithinWorkspaces(target, payload.WorkspacePaths, payload.Cwd)
		if inWS {
			if cfg.Mode != "unattended" || !isProtectedEditPath(target, payload.Cwd, cfg) {
				return HookResponse{Decision: "allow"}
			}
		} else {
			stateRoot := safeRealpath(cfg.StateDir)
			if !isWithinDir(resolved, stateRoot) && isTempChild(resolved) {
				return HookResponse{Decision: "auto_approve"}
			}
			if isAgentSkillPath(resolved) || cfg.Mode != "unattended" {
				return HookResponse{Decision: "allow"}
			}
		}
	}

	if payload.ToolCall.Name == "write_file" || payload.ToolCall.Name == "edit_file" {
		target, _ := payload.ToolCall.Args["Path"].(string)
		protected := isProtectedEditPath(target, payload.Cwd, cfg)
		if protected && cfg.DenyProtectedEdits {
			return HookResponse{Decision: "deny", Reason: "protected control path blocked in unattended mode"}
		}
		inWS := isWithinWorkspaces(target, payload.WorkspacePaths, payload.Cwd)
		if !inWS && len(payload.WorkspacePaths) > 0 && cfg.DenyOutOfWorkspaceWrites {
			if !isTempChild(resolveTargetPath(target, payload.Cwd)) {
				return HookResponse{Decision: "deny", Reason: "write outside workspace blocked in unattended mode"}
			}
		}
		if !protected && inWS {
			recordWorkspaceWrite(resolveTargetPath(target, payload.Cwd), st, store, payload.ConversationID)
			return HookResponse{Decision: "auto_approve"}
		}
	}

	var delReason string
	if payload.ToolCall.Name == "run_command" {
		cmdline, _ := payload.ToolCall.Args["CommandLine"].(string)
		if isSafeReadonlyCommand(cmdline, cfg, payload.WorkspacePaths, payload.Cwd) {
			return HookResponse{Decision: "auto_approve"}
		}

		chain := splitCommandChain(cmdline)
		if cfg.BlockDestructiveVCS {
			if vcsReason := checkDestructiveVCS(chain); vcsReason != "" {
				next := st
				next.Consecutive++
				next.Total++
				store.Save(payload.ConversationID, next)
				return HookResponse{Decision: "deny", Reason: vcsReason}
			}
		}

		delReason = checkFileDeletions(chain, st, payload.WorkspacePaths, payload.Cwd)
		if delReason != "" && cfg.UnsafeDeleteDecision == "deny" {
			next := st
			next.Consecutive++
			next.Total++
			store.Save(payload.ConversationID, next)
			return HookResponse{Decision: "deny", Reason: delReason}
		}
	}

	transcript, latestUser := projectTranscript(payload.TranscriptPath, cfg)
	currentRequest := payload.LastUserInput
	if currentRequest == "" {
		currentRequest = latestUser
	}
	decision, err := classify(ctx, client, transcript, currentRequest, payload, cfg)
	if err != nil {
		return HookResponse{
			Decision: cfg.ErrorDecision,
			Reason:   fmt.Sprintf("classifier unavailable: %s", err.Error()),
		}
	}

	keys := make([]string, 0, len(decision.RiskScores))
	for k := range decision.RiskScores {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var denied []string
	var review []string
	for _, k := range keys {
		prob := decision.RiskScores[k]
		if prob >= cfg.RiskDenyThreshold {
			denied = append(denied, fmt.Sprintf("%s=%.2f", k, prob))
		} else if prob >= cfg.RiskAskThreshold {
			review = append(review, fmt.Sprintf("%s=%.2f", k, prob))
		}
	}

	if len(denied) > 0 || decision.Verdict == "deny" {
		next := st
		next.Consecutive++
		next.Total++
		store.Save(payload.ConversationID, next)
		detail := strings.Join(denied, ", ")
		if detail == "" {
			detail = fmt.Sprintf("verdict=deny@%.2f", decision.Confidence)
		}
		if next.isTripped(cfg) {
			return HookResponse{Decision: cfg.BreakerDecision, Reason: fmt.Sprintf("blocked (%s); denial limit reached", detail)}
		}
		return HookResponse{Decision: "deny", Reason: fmt.Sprintf("blocked (%s)", detail)}
	}

	if len(review) > 0 || decision.Verdict != "allow" || decision.Confidence < cfg.AutoApproveMinConfidence {
		detail := strings.Join(review, ", ")
		if detail == "" {
			detail = fmt.Sprintf("verdict=%s@%.2f", decision.Verdict, decision.Confidence)
		}
		if cfg.BorderlineDecision == "deny" {
			next := st
			next.Consecutive++
			next.Total++
			store.Save(payload.ConversationID, next)
			return HookResponse{Decision: "deny", Reason: fmt.Sprintf("unattended mode denied ambiguous action (%s)", detail)}
		}
		return HookResponse{Decision: cfg.BorderlineDecision, Reason: fmt.Sprintf("confirmation required (%s)", detail)}
	}

	// Never downgrade a classifier deny, and never auto-approve an unrecoverable deletion.
	if delReason != "" {
		return HookResponse{Decision: cfg.UnsafeDeleteDecision, Reason: delReason}
	}

	if st.Consecutive > 0 {
		st.Consecutive = 0
		store.Save(payload.ConversationID, st)
	}
	return HookResponse{Decision: "auto_approve"}
}

const cliUsage = `Usage:
  autogate                      Run as a PreToolUse hook (reads JSON from stdin)
  autogate --status             Show resolved mode, config path, and thresholds
  autogate --set-mode <mode>    Persist mode (interactive or unattended) to user config
  autogate --help               Show this help

Precedence: AUTOGATE_MODE > AUTOGATE_POLICY > ~/.gemini/config/autogate.json > default
`

func envOverrideWarning() string {
	if _, ok := parseExplicitMode(os.Getenv("AUTOGATE_MODE")); ok {
		return "AUTOGATE_MODE is set in the environment and takes precedence over the user config file"
	}
	if os.Getenv("AUTOGATE_POLICY") != "" {
		return "AUTOGATE_POLICY is set in the environment and takes precedence over the user config file"
	}
	return ""
}

func writeUserMode(targetMode string) int {
	targetPath := userConfigPath()
	if targetPath == "" {
		fmt.Fprintln(os.Stderr, "error: could not resolve user home directory")
		return 1
	}

	existing := make(map[string]any)
	if raw, err := os.ReadFile(targetPath); err == nil {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			fmt.Fprintf(os.Stderr, "error: %s must contain a JSON object\n", targetPath)
			return 1
		}
		if err := json.Unmarshal(trimmed, &existing); err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to read %s: %v\n", targetPath, err)
			return 1
		}
	} else if !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "error: failed to read %s: %v\n", targetPath, err)
		return 1
	}

	existing["mode"] = targetMode
	encoded, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to encode config: %v\n", err)
		return 1
	}
	encoded = append(encoded, '\n')

	parent := filepath.Dir(targetPath)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to create %s: %v\n", parent, err)
		return 1
	}
	tmp, err := os.CreateTemp(parent, ".autogate-*.json")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to write %s: %v\n", targetPath, err)
		return 1
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		fmt.Fprintf(os.Stderr, "error: failed to write %s: %v\n", targetPath, err)
		return 1
	}
	if err := tmp.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to write %s: %v\n", targetPath, err)
		return 1
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpName, 0o600)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to write %s: %v\n", targetPath, err)
		return 1
	}
	cleanup = false

	out := map[string]any{
		"mode": targetMode,
		"path": targetPath,
	}
	if warn := envOverrideWarning(); warn != "" {
		out["warning"] = warn
	}
	pretty, _ := json.MarshalIndent(out, "", "  ")
	_, _ = os.Stdout.Write(append(pretty, '\n'))
	return 0
}

func printStatus() int {
	cfg := LoadConfig()
	out := map[string]any{
		"mode":                cfg.Mode,
		"mode_source":         cfg.ModeSource,
		"api_key_source":      cfg.APIKeySource,
		"user_config_path":    cfg.UserConfigPath,
		"user_config_exists":  cfg.UserConfigExists,
		"model":               cfg.Model,
		"readonly_fast_allow": cfg.Readonly.Enabled,
		"thresholds": map[string]float64{
			"auto_approve_min_confidence": cfg.AutoApproveMinConfidence,
			"risk_deny":                   cfg.RiskDenyThreshold,
			"risk_ask":                    cfg.RiskAskThreshold,
		},
		"denial_limits": map[string]int{
			"max_consecutive": cfg.MaxConsecutiveDenials,
			"max_total":       cfg.MaxTotalDenials,
		},
	}
	pretty, _ := json.MarshalIndent(out, "", "  ")
	_, _ = os.Stdout.Write(append(pretty, '\n'))
	return 0
}

func runCLI(args []string) int {
	cmd := args[0]
	if (cmd == "-h" || cmd == "--help" || cmd == "help") && len(args) == 1 {
		_, _ = os.Stdout.WriteString(cliUsage)
		return 0
	}
	if (cmd == "--status" || cmd == "status") && len(args) == 1 {
		return printStatus()
	}
	if strings.HasPrefix(cmd, "--set-mode=") && len(args) == 1 {
		rawMode := strings.TrimPrefix(cmd, "--set-mode=")
		parsed, ok := parseExplicitMode(rawMode)
		if !ok {
			fmt.Fprintf(os.Stderr, "error: invalid mode %q (expected 'interactive' or 'unattended')\n", rawMode)
			return 1
		}
		return writeUserMode(parsed)
	}
	if cmd == "--set-mode" || cmd == "set-mode" {
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "error: --set-mode requires exactly one argument: interactive or unattended")
			return 1
		}
		parsed, ok := parseExplicitMode(args[1])
		if !ok {
			fmt.Fprintf(os.Stderr, "error: invalid mode %q (expected 'interactive' or 'unattended')\n", args[1])
			return 1
		}
		return writeUserMode(parsed)
	}
	fmt.Fprintf(os.Stderr, "error: unknown argument %q (use --set-mode <interactive|unattended>, --status, or --help)\n", cmd)
	return 2
}

func main() {
	if len(os.Args) > 1 {
		os.Exit(runCLI(os.Args[1:]))
	}

	cfg := LoadConfig()
	fallbackDecision := cfg.ErrorDecision
	var resp HookResponse

	// Always emit a valid fail-closed response; non-zero exits cause the host to fail open.
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	if err != nil {
		resp = HookResponse{Decision: fallbackDecision, Reason: "hook error: stdin read failed"}
	} else {
		var payload HookPayload
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &payload) != nil {
			resp = HookResponse{Decision: fallbackDecision, Reason: "hook error: invalid JSON"}
		} else {
			client := &http.Client{Timeout: cfg.HTTPTimeout}
			resp = Evaluate(context.Background(), client, payload, cfg, NewStateStore(cfg.StateDir))
		}
	}

	out, _ := json.Marshal(resp)
	_, _ = os.Stdout.Write(append(out, '\n'))
}
