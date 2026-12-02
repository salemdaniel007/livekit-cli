// Copyright 2026 LiveKit, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"charm.land/huh/v2"
	"github.com/urfave/cli/v3"

	"github.com/livekit/livekit-cli/v2/pkg/config"
	"github.com/livekit/livekit-cli/v2/pkg/util"
)

// legacyAuthEnv selects API-key auth for every command run with it set, as
// --legacy-auth does for one. A CI job or a shell profile sets it once to
// keep using API keys. An explicit --user-auth still wins over it.
const legacyAuthEnv = "LIVEKIT_LEGACY_AUTH"

// reasonSavedLegacy is the authDecision.reason of the saved choice to keep
// using API keys.
const reasonSavedLegacy = "auth_mode: legacy in the CLI config"

// reasonSelfHostedKey is the authDecision.reason of using the API key of a
// self-hosted server because nobody is signed in.
const reasonSelfHostedKey = "nobody is signed in, and an API key for a self-hosted server is configured"

// authDecision is how a command authenticates, and why.
type authDecision struct {
	// userAuth is true for a signed-in user's session, false for API keys.
	userAuth bool
	// explicit is true when the user chose the mode for this run, with
	// --legacy-auth, --user-auth or legacyAuthEnv.
	explicit bool
	// fallback is true when API keys are used only because nobody is signed
	// in and a LiveKit Cloud key is at hand (rule 9 of resolveAuthMode). The
	// command says so, since signing in is the default: see
	// announceAuthFallback.
	fallback bool
	// reason names what decided the mode, for --verbose.
	reason string
}

// resolveAuthMode decides how cmd authenticates. It is the one place the
// mode is decided: userAuthEnabled and legacyAuthForced only read it.
// Signing in is the default, and API keys are used when something asks for
// them. The first match wins:
//
//  1. --legacy-auth: API keys
//  2. --user-auth: the signed-in user (the two flags together are a usage
//     error). It is the default, and stays as a flag so that it can override
//     the rules below
//  3. LIVEKIT_LEGACY_AUTH: API keys
//  4. --dev: API keys (the local dev server's)
//  5. --api-key or --api-secret on the command line: API keys
//  6. a self-hosted server is the target (see selfHostedTarget): API keys
//  7. auth_mode: legacy in the CLI config, saved when the user chose to keep
//     using API keys: API keys
//  8. a user is signed in: that user. A user whose session has expired counts
//     when lk can ask them to sign in again
//  9. nobody is signed in, and an API key is at hand (LIVEKIT_API_KEY and
//     LIVEKIT_API_SECRET, or a project saved in the CLI config): API keys.
//     When the key is for LiveKit Cloud, this is a fallback that the command
//     announces; a key for a self-hosted server has nothing to sign in to
//  10. otherwise the signed-in user, whom the command then asks to sign in
//
// LIVEKIT_API_KEY, LIVEKIT_API_SECRET and LIVEKIT_URL in the environment
// don't switch a signed-in user to API keys by themselves (rule 5 is for the
// command line), since many shells have them set and would otherwise be
// silently put on the API-key path. A later major version is to drop rule 9,
// once CI has an identity of its own to sign in with.
func resolveAuthMode(cmd *cli.Command) authDecision {
	return decideAuthMode(cmd, authConfig(), !SkipPrompts(cmd))
}

// decideAuthMode is resolveAuthMode for the CLI config conf, in a run that
// can (interactive) or can't ask the user to sign in.
func decideAuthMode(cmd *cli.Command, conf *config.CLIConfig, interactive bool) authDecision {
	switch {
	case cmd.Bool("legacy-auth"):
		return authDecision{explicit: true, reason: "--legacy-auth"}
	case cmd.Bool("user-auth"):
		return authDecision{userAuth: true, explicit: true, reason: "--user-auth"}
	}
	if on, err := legacyAuthFromEnv(); on && err == nil {
		return authDecision{explicit: true, reason: legacyAuthEnv}
	}
	if cmd.Bool("dev") {
		return authDecision{reason: "--dev"}
	}
	for _, f := range []*envFlagSource{apiKeyEnv, apiSecretEnv} {
		if f.onCommandLine(cmd) {
			return authDecision{reason: "--" + f.flag}
		}
	}
	if why := selfHostedTarget(cmd, conf); why != "" {
		return authDecision{reason: why}
	}
	if conf.AuthMode == config.AuthModeLegacy {
		return authDecision{reason: reasonSavedLegacy}
	}
	switch {
	case hasValidSession(conf):
		return authDecision{userAuth: true, reason: "a user is signed in"}
	case hasSignedInUser(conf) && interactive:
		return authDecision{userAuth: true, reason: "a user's session has expired"}
	case cloudKeyAtHand(cmd, conf):
		return authDecision{fallback: true, reason: "nobody is signed in, and an API key is configured"}
	case apiKeyAtHand(cmd, conf):
		return authDecision{reason: reasonSelfHostedKey}
	}
	return authDecision{userAuth: true, reason: "default"}
}

// selfHostedTarget says why cmd targets a self-hosted LiveKit server, which
// only API keys can reach, or returns "". It does when:
//
//   - --url or LIVEKIT_URL is a server that isn't LiveKit Cloud's or a
//     signed-in user's project's, and either an API key and secret come with
//     it, or it was passed on the command line and nobody is signed in (so
//     the error is about the missing key, not about signing in);
//   - --project names an API-key project in the CLI config whose URL is such
//     a server.
//
// A URL alone doesn't count for a signed-in user: an agent run takes it as
// where the agent connects, and other commands refuse it (see
// resolveProjectRef).
func selfHostedTarget(cmd *cli.Command, conf *config.CLIConfig) string {
	selfHosted := func(url string) bool {
		if url == "" {
			return false
		}
		if _, sub := cloudProject(url); sub != "" {
			return false
		}
		for i := range conf.Users {
			for _, p := range conf.Users[i].Projects {
				if p.URL != "" && sameProjectURL(p.URL, url) {
					return false
				}
			}
		}
		return true
	}
	root := cmd.Root()
	if url := root.String("url"); root.IsSet("url") && selfHosted(url) {
		from := "LIVEKIT_URL"
		if urlEnv.onCommandLine(cmd) {
			from = "--url"
		}
		switch {
		case cmd.String("api-key") != "" && cmd.String("api-secret") != "":
			return from + " is a self-hosted server, with an API key"
		case from == "--url" && !hasValidSession(conf):
			return "--url is a self-hosted server, and nobody is signed in"
		}
	}
	if name := cmd.String("project"); name != "" {
		if lp := findConfigProject(conf, name); lp != nil && selfHosted(lp.URL) {
			return "--project names a self-hosted server in the CLI config"
		}
	}
	return ""
}

// authFlagUsed is the flag that chose this run's auth mode (--legacy-auth or
// --user-auth), or "" when none did. A command that prints a follow-up
// command repeats it, so that one runs in the same mode. initLogger sets it.
var authFlagUsed string

// explicitAuthFlag returns the auth mode flag passed to cmd, or "".
func explicitAuthFlag(cmd *cli.Command) string {
	switch {
	case cmd.Bool("legacy-auth"):
		return "--legacy-auth"
	case cmd.Bool("user-auth"):
		return "--user-auth"
	}
	return ""
}

// hasValidSession reports whether any user is signed in with a session that
// hasn't expired.
func hasValidSession(conf *config.CLIConfig) bool {
	for i := range conf.Users {
		if conf.Users[i].SessionValid() {
			return true
		}
	}
	return false
}

// apiKeyAtHand reports whether cmd has an API key and secret to use: from
// LIVEKIT_API_KEY and LIVEKIT_API_SECRET, or a project in the CLI config.
func apiKeyAtHand(cmd *cli.Command, conf *config.CLIConfig) bool {
	if cmd.String("api-key") != "" && cmd.String("api-secret") != "" {
		return true
	}
	for _, p := range conf.Projects {
		if p.APIKey != "" && p.APISecret != "" {
			return true
		}
	}
	return false
}

// cloudKeyAtHand reports whether the API key cmd has to use (see
// apiKeyAtHand) is for LiveKit Cloud: an inline key and secret go to the
// inline URL, which is a local server's unless set; without them, a project
// in the CLI config on LiveKit Cloud's domain counts.
func cloudKeyAtHand(cmd *cli.Command, conf *config.CLIConfig) bool {
	onCloud := func(url string) bool {
		_, sub := cloudProject(url)
		return sub != ""
	}
	if cmd.String("api-key") != "" && cmd.String("api-secret") != "" {
		root := cmd.Root()
		return root.IsSet("url") && onCloud(root.String("url"))
	}
	for _, p := range conf.Projects {
		if p.APIKey != "" && p.APISecret != "" && onCloud(p.URL) {
			return true
		}
	}
	return false
}

// legacyAuthFromEnv reads legacyAuthEnv: unset or empty is false, otherwise it
// must parse as a boolean (1, true, 0, false, ...).
func legacyAuthFromEnv() (bool, error) {
	v := strings.TrimSpace(os.Getenv(legacyAuthEnv))
	if v == "" {
		return false, nil
	}
	on, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q: set it to true or false", legacyAuthEnv, v)
	}
	return on, nil
}

// userAuthEnabled reports whether the command runs with a signed-in user's
// session (user auth) rather than API keys. See resolveAuthMode.
func userAuthEnabled(cmd *cli.Command) bool {
	return resolveAuthMode(cmd).userAuth
}

// legacyAuthForced reports whether the user explicitly chose API-key auth,
// with --legacy-auth or LIVEKIT_LEGACY_AUTH. See resolveAuthMode.
func legacyAuthForced(cmd *cli.Command) bool {
	d := resolveAuthMode(cmd)
	return !d.userAuth && d.explicit
}

// authConf caches the CLI config that resolveAuthMode reads, which commands
// ask for many times in a run, until the file changes (a sign-in, say).
var authConf struct {
	conf    *config.CLIConfig
	path    string
	modTime time.Time
	size    int64
}

// authConfig returns the CLI config as it is on disk, or an empty one when
// it can't be read: the command that needs it reports the error.
func authConfig() *config.CLIConfig {
	path, err := config.Path()
	if err != nil {
		return &config.CLIConfig{}
	}
	var modTime time.Time
	var size int64 = -1
	if st, err := os.Stat(path); err == nil {
		modTime, size = st.ModTime(), st.Size()
	}
	if authConf.conf != nil && authConf.path == path && authConf.modTime.Equal(modTime) && authConf.size == size {
		return authConf.conf
	}
	conf, err := config.LoadOrCreate()
	if err != nil || conf == nil {
		conf = &config.CLIConfig{}
	}
	authConf.conf, authConf.path, authConf.modTime, authConf.size = conf, path, modTime, size
	return conf
}

// envFlagSource is the environment variable source of a global flag (--url,
// --api-key or --api-secret). It records whether the flag's value came from
// the variable or the command line, which their values can't tell apart when
// they're equal: urfave/cli sets a flag from its variable by looking it up
// and then setting it, and from the command line by setting it alone (later,
// when the flag follows the subcommand), and runs the flag's Validator on
// every set.
type envFlagSource struct {
	cli.ValueSource
	flag    string
	env     string
	looked  bool // a lookup found the variable, and its set is next
	fromEnv bool // the flag's last set came from the variable
}

var (
	urlEnv       = newEnvFlagSource("url", "LIVEKIT_URL")
	apiKeyEnv    = newEnvFlagSource("api-key", "LIVEKIT_API_KEY")
	apiSecretEnv = newEnvFlagSource("api-secret", "LIVEKIT_API_SECRET")
)

func newEnvFlagSource(flag, env string) *envFlagSource {
	return &envFlagSource{ValueSource: cli.EnvVar(env), flag: flag, env: env}
}

func (s *envFlagSource) chain() cli.ValueSourceChain {
	return cli.ValueSourceChain{Chain: []cli.ValueSource{s}}
}

func (s *envFlagSource) Lookup() (string, bool) {
	v, ok := s.ValueSource.Lookup()
	s.looked = ok
	return v, ok
}

// set is the flag's Validator: it runs on each set, last one winning.
func (s *envFlagSource) set(string) error {
	s.fromEnv, s.looked = s.looked, false
	return nil
}

// onCommandLine reports whether the flag was passed on cmd's command line,
// rather than left unset or set from the variable.
func (s *envFlagSource) onCommandLine(cmd *cli.Command) bool {
	return cmd.Root().IsSet(s.flag) && !s.fromEnv
}

// IsFromEnv and Key keep the variable in the flag's help and EnvKeys.
func (s *envFlagSource) IsFromEnv() bool { return true }
func (s *envFlagSource) Key() string     { return s.env }

// authFreeCommands are the top-level commands that never authenticate, or
// (lk cloud) do the signing in themselves: announceAuthFallback has nothing
// to say to them.
var authFreeCommands = map[string]bool{
	"cloud":                    true,
	"docs":                     true,
	"skills":                   true,
	"theme":                    true,
	"update":                   true,
	"can-update":               true,
	"generate-docs":            true,
	"generate-fish-completion": true,
}

// helpOnlyGroups are the command groups with no action of their own: run
// without a subcommand, one only prints its help. main fills it in.
var helpOnlyGroups = map[*cli.Command]bool{}

// The answers to announceAuthFallback's question.
const (
	migrateSignIn = "sign-in"
	migrateKeep   = "keep"
	migrateLater  = "later"
)

// announceAuthFallback speaks up when cmd uses an API key only because
// nobody is signed in (rule 9 of resolveAuthMode), which is what a machine
// set up before LiveKit CLI 3 does. Before 3, API keys were the default; now
// signing in is.
//
// A terminal is asked what to do: sign in now (the command then runs as that
// user), keep using API keys (saved as auth_mode: legacy, so it isn't asked
// again), or decide later (it asks again next time). A run that can't ask
// (CI, a script, a coding agent) goes on with the API key and prints one
// warning, which LIVEKIT_LEGACY_AUTH or --legacy-auth turns off.
func announceAuthFallback(ctx context.Context, cmd *cli.Command) error {
	if !resolveAuthMode(cmd).fallback {
		return nil
	}
	top, _, _ := strings.Cut(commandName(cmd), " ")
	if top == "" || top == cmd.Root().Name || authFreeCommands[top] {
		return nil
	}
	if helpOnlyGroups[leafCommand(cmd)] {
		return nil
	}
	if SkipPrompts(cmd) {
		out.Warnf("Nobody is signed in, so this command uses an API key. LiveKit CLI 3 signs in to LiveKit Cloud by default: "+
			"run %s to sign in, or set %s=1 (or pass --legacy-auth) to keep using API keys without this warning.", signInCommand(), legacyAuthEnv)
		return nil
	}

	choice := migrateSignIn
	if err := huh.NewForm(huh.NewGroup(huh.NewSelect[string]().
		Title("LiveKit CLI 3 signs in with your LiveKit Cloud account").
		Description("Nobody is signed in on this machine, which has API keys set up from before.\nSigned in, each person has their own access to your projects, and what they do is on record.").
		Options(
			huh.NewOption("Sign in now", migrateSignIn),
			huh.NewOption("Keep using API keys", migrateKeep),
			huh.NewOption("Not now (ask again next time)", migrateLater),
		).
		Value(&choice).
		WithTheme(util.FormTheme()))).
		RunWithContext(ctx); err != nil {
		return err
	}
	switch choice {
	case migrateSignIn:
		return signInUser(ctx, cmd, "")
	case migrateKeep:
		conf, err := config.LoadOrCreate()
		if err != nil {
			return err
		}
		conf.AuthMode = config.AuthModeLegacy
		if err := conf.PersistIfNeeded(); err != nil {
			return err
		}
		out.Statusf("lk will keep using API keys. Run %s whenever you want to sign in instead.", util.Accented("lk cloud auth"))
	}
	return nil
}
