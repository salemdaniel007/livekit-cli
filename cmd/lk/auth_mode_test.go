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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"

	"github.com/livekit/livekit-cli/v2/pkg/config"
)

// authModeTestFlags returns fresh copies of the global flags resolveAuthMode reads,
// wired to the same environment sources as the real ones.
func authModeTestFlags() []cli.Flag {
	return []cli.Flag{
		&cli.BoolFlag{Name: "user-auth", Aliases: []string{"experimental-auth"}},
		&cli.BoolFlag{Name: "legacy-auth"},
		&cli.BoolFlag{Name: "dev"},
		&cli.BoolFlag{Name: "yes"},
		&cli.StringFlag{Name: "project"},
		&cli.StringFlag{Name: "url", Sources: urlEnv.chain(), Validator: urlEnv.set, Value: "http://localhost:7880"},
		&cli.StringFlag{Name: "api-key", Sources: apiKeyEnv.chain(), Validator: apiKeyEnv.set},
		&cli.StringFlag{Name: "api-secret", Sources: apiSecretEnv.chain(), Validator: apiSecretEnv.set},
	}
}

// TestDecideAuthMode checks each rule of resolveAuthMode, in order, and that
// credentials in the environment alone don't take a signed-in user off their
// session.
func TestDecideAuthMode(t *testing.T) {
	const selfHosted = "ws://lab.internal:7880"
	user := func(expiry int64) config.UserConfig {
		return config.UserConfig{Id: "u_1", Email: "dev@example.com", SessionToken: "st_1", SessionExpiry: expiry,
			Projects: []config.UserProjectConfig{
				{ProjectId: "p_1", Name: "one", URL: "wss://one.livekit.cloud"},
				{ProjectId: "p_2", Name: "calls", URL: "wss://calls.example.org"},
			}}
	}
	saved := []config.ProjectConfig{
		{Name: "one", ProjectId: "p_1", URL: "wss://one.livekit.cloud", APIKey: "APIone", APISecret: "secretone"},
		{Name: "lab", URL: selfHosted, APIKey: "APIlab", APISecret: "secretlab"},
	}
	nobody := &config.CLIConfig{}
	signedIn := &config.CLIConfig{Users: []config.UserConfig{user(0)}, Projects: saved}
	expired := &config.CLIConfig{Users: []config.UserConfig{user(1)}}
	expiredWithKeys := &config.CLIConfig{Users: []config.UserConfig{user(1)}, Projects: saved}
	keysOnly := &config.CLIConfig{Projects: saved}
	keptKeys := &config.CLIConfig{Users: []config.UserConfig{user(0)}, Projects: saved, AuthMode: config.AuthModeLegacy}

	envPair := map[string]string{"LIVEKIT_API_KEY": "APIenv", "LIVEKIT_API_SECRET": "secretenv"}
	with := func(base map[string]string, k, v string) map[string]string {
		m := map[string]string{k: v}
		for bk, bv := range base {
			m[bk] = bv
		}
		return m
	}
	userAuth := func(reason string) authDecision { return authDecision{userAuth: true, reason: reason} }
	apiKey := func(reason string) authDecision { return authDecision{reason: reason} }
	const signedInReason = "a user is signed in"
	fallback := authDecision{fallback: true, reason: "nobody is signed in, and an API key is configured"}

	cases := []struct {
		name        string
		conf        *config.CLIConfig
		env         map[string]string
		interactive bool
		args        []string
		want        authDecision
	}{
		// 1-3: the explicit choices.
		{name: "--legacy-auth", conf: signedIn, args: []string{"--legacy-auth"}, want: authDecision{explicit: true, reason: "--legacy-auth"}},
		{name: "--user-auth", conf: keysOnly, args: []string{"--user-auth"}, want: authDecision{userAuth: true, explicit: true, reason: "--user-auth"}},
		{name: "--experimental-auth", conf: keysOnly, args: []string{"--experimental-auth"}, want: authDecision{userAuth: true, explicit: true, reason: "--user-auth"}},
		{name: "env", conf: signedIn, env: map[string]string{legacyAuthEnv: "1"}, want: authDecision{explicit: true, reason: legacyAuthEnv}},
		{name: "env spelled true", conf: signedIn, env: map[string]string{legacyAuthEnv: "true"}, want: authDecision{explicit: true, reason: legacyAuthEnv}},
		{name: "env off", conf: signedIn, env: map[string]string{legacyAuthEnv: "0"}, want: userAuth(signedInReason)},
		// initLogger rejects it before any command runs; here it's just not on.
		{name: "env invalid", conf: signedIn, env: map[string]string{legacyAuthEnv: "maybe"}, want: userAuth(signedInReason)},
		{name: "--user-auth beats env", conf: signedIn, env: map[string]string{legacyAuthEnv: "1"}, args: []string{"--user-auth"},
			want: authDecision{userAuth: true, explicit: true, reason: "--user-auth"}},
		{name: "--user-auth beats credential flags", conf: signedIn, args: []string{"--user-auth", "--api-key", "k", "--api-secret", "s", "--url", selfHosted},
			want: authDecision{userAuth: true, explicit: true, reason: "--user-auth"}},
		// devUnderUserAuthGate refuses this one.
		{name: "--user-auth beats --dev", conf: signedIn, args: []string{"--user-auth", "--dev"}, want: authDecision{userAuth: true, explicit: true, reason: "--user-auth"}},

		// 4-5: asking for an API key on the command line.
		{name: "--dev", conf: signedIn, args: []string{"--dev"}, want: apiKey("--dev")},
		{name: "--api-key", conf: signedIn, args: []string{"--api-key", "k", "--api-secret", "s"}, want: apiKey("--api-key")},
		{name: "--api-secret alone", conf: signedIn, args: []string{"--api-secret", "s"}, want: apiKey("--api-secret")},
		{name: "--api-key equal to LIVEKIT_API_KEY", conf: signedIn, env: envPair, args: []string{"--api-key", "APIenv"}, want: apiKey("--api-key")},
		{name: "key and secret in the environment", conf: signedIn, env: envPair, want: userAuth(signedInReason)},
		{name: "key, secret and Cloud URL in the environment", conf: signedIn, env: with(envPair, "LIVEKIT_URL", "wss://other.livekit.cloud"), want: userAuth(signedInReason)},

		// 6: a self-hosted server.
		{name: "self-hosted LIVEKIT_URL with a key", conf: signedIn, env: with(envPair, "LIVEKIT_URL", selfHosted),
			want: apiKey("LIVEKIT_URL is a self-hosted server, with an API key")},
		{name: "self-hosted --url with a key", conf: signedIn, env: envPair, args: []string{"--url", selfHosted},
			want: apiKey("--url is a self-hosted server, with an API key")},
		{name: "self-hosted --url equal to LIVEKIT_URL, with a key", conf: signedIn, env: with(envPair, "LIVEKIT_URL", selfHosted), args: []string{"--url", selfHosted},
			want: apiKey("--url is a self-hosted server, with an API key")},
		{name: "self-hosted LIVEKIT_URL alone", conf: signedIn, env: map[string]string{"LIVEKIT_URL": selfHosted}, want: userAuth(signedInReason)},
		{name: "self-hosted --url alone", conf: signedIn, args: []string{"--url", selfHosted}, want: userAuth(signedInReason)},
		{name: "self-hosted --url alone, nobody signed in", conf: nobody, args: []string{"--url", selfHosted},
			want: apiKey("--url is a self-hosted server, and nobody is signed in")},
		{name: "self-hosted LIVEKIT_URL alone, nobody signed in", conf: nobody, env: map[string]string{"LIVEKIT_URL": selfHosted}, want: userAuth("default")},
		{name: "the user's project on its own domain, with a key", conf: signedIn, env: with(envPair, "LIVEKIT_URL", "wss://calls.example.org"), want: userAuth(signedInReason)},
		{name: "--project names a saved self-hosted server", conf: signedIn, args: []string{"--project", "lab"},
			want: apiKey("--project names a self-hosted server in the CLI config")},
		{name: "--project names a saved Cloud project", conf: signedIn, args: []string{"--project", "one"}, want: userAuth(signedInReason)},

		// 7: the saved choice.
		{name: "kept API keys", conf: keptKeys, want: apiKey(reasonSavedLegacy)},
		{name: "kept API keys, --user-auth", conf: keptKeys, args: []string{"--user-auth"}, want: authDecision{userAuth: true, explicit: true, reason: "--user-auth"}},

		// 8-10: who is signed in.
		{name: "signed in", conf: signedIn, want: userAuth(signedInReason)},
		{name: "expired, in a terminal", conf: expiredWithKeys, interactive: true, want: userAuth("a user's session has expired")},
		{name: "expired, no terminal, saved keys", conf: expiredWithKeys, want: fallback},
		{name: "expired, no terminal, no keys", conf: expired, want: userAuth("default")},
		{name: "nobody signed in, saved keys", conf: keysOnly, want: fallback},
		{name: "nobody signed in, saved keys, in a terminal", conf: keysOnly, interactive: true, want: fallback},
		{name: "nobody signed in, Cloud key in the environment", conf: nobody, env: with(envPair, "LIVEKIT_URL", "wss://one.livekit.cloud"), want: fallback},
		// A key for a self-hosted server has nothing to sign in to, so it
		// isn't a fallback to announce.
		{name: "nobody signed in, key and secret in the environment", conf: nobody, env: envPair, want: apiKey(reasonSelfHostedKey)},
		{name: "nobody signed in, saved self-hosted key", conf: &config.CLIConfig{Projects: saved[1:]}, want: apiKey(reasonSelfHostedKey)},
		{name: "expired, no terminal, saved self-hosted key", conf: &config.CLIConfig{Users: []config.UserConfig{user(1)}, Projects: saved[1:]}, want: apiKey(reasonSelfHostedKey)},
		{name: "nobody signed in, half a key in the environment", conf: nobody, env: map[string]string{"LIVEKIT_API_KEY": "APIenv"}, want: userAuth("default")},
		{name: "nothing at all", conf: nobody, want: userAuth("default")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, name := range []string{legacyAuthEnv, "LIVEKIT_URL", "LIVEKIT_API_KEY", "LIVEKIT_API_SECRET"} {
				t.Setenv(name, tc.env[name])
			}
			// A fresh command each time: urfave/cli keeps flag state between runs.
			decide := func(args ...string) authDecision {
				var got authDecision
				cmd := &cli.Command{
					Name:  "lk",
					Flags: authModeTestFlags(),
					Commands: []*cli.Command{{Name: "run", Action: func(_ context.Context, cmd *cli.Command) error {
						got = decideAuthMode(cmd, tc.conf, tc.interactive)
						return nil
					}}},
				}
				require.NoError(t, cmd.Run(context.Background(), append([]string{"lk"}, args...)))
				return got
			}
			// Global flags work on either side of the subcommand.
			assert.Equal(t, tc.want, decide(append(append([]string{}, tc.args...), "run")...))
			assert.Equal(t, tc.want, decide(append([]string{"run"}, tc.args...)...), "flags after the subcommand")
		})
	}

	t.Setenv(legacyAuthEnv, "maybe")
	_, err := legacyAuthFromEnv()
	assert.EqualError(t, err, `LIVEKIT_LEGACY_AUTH="maybe": set it to true or false`)
}
