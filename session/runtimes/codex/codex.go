// Package codex is Codex as a runtime of Forager: the contract's descriptor for it, and
// the check of its launch arguments. The session reads its standard output, adds its
// hooks to Codex's system hook file behind a wall, and passes the descriptor's config as
// --config pairs. The join fails
// when the launch's arguments change those settings, or the other settings below,
// through a flag of Codex's.
package codex

import (
	"fmt"
	"io/fs"
	"strings"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/session/runtimes"
)

// Name is the runtime's name.
const Name = "codex"

// descriptorPath is the descriptor in the contract.
const descriptorPath = "runtimes/codex/descriptor.yaml"

// New is Codex by the contract's descriptor.
func New() (runtimes.Runtime, error) {
	b, err := fs.ReadFile(contracts.FS, descriptorPath)
	if err != nil {
		return nil, err
	}
	return Described(descriptorPath, b, nil)
}

// Module is the code of Codex that a descriptor cannot contain: the check of the
// launch's arguments, and the usage of a launch from its rollouts.
var Module = runtimes.Module{Name: Name, Args: checkArgs, Results: results{}}

// Described is Codex by the descriptor document, name being where it was read, with
// the check of the launch's arguments for the flags of Codex 0.167.2 below. A caller
// that resolves the name codex, the contract's descriptor or a machine's codex.yaml,
// builds Codex with it or with [Module], so every launch of Codex gets the check.
func Described(name string, document []byte, installers map[string]runtimes.Installer) (runtimes.Runtime, error) {
	m := Module
	m.Installers = installers
	return runtimes.DescribedWith(name, document, m)
}

// The flags of Codex 0.167.2 that change a setting the session passes, other than
// --config (codex-rs utils/cli/src/config_override.rs, utils/cli/src/shared_options.rs,
// cli/src/main.rs, tui/src/cli.rs). -c is the short form of --config. --oss and
// --local-provider select a local model provider in place of model_provider;
// --profile and -p layer $CODEX_HOME/<name>.config.toml over the settings; --search
// sets web_search; --enable and --disable set features.<name>; --ignore-user-config
// skips $CODEX_HOME/config.toml, which a composer writes for a walled run;
// --dangerously-bypass-hook-trust runs hooks without the trust Codex stores for them;
// --remote connects Codex to a remote app server (codex --help of 0.167.2).
const (
	flagConfig        = "--config"
	flagShort         = "-c"
	flagOSS           = "--oss"
	flagLocalProvider = "--local-provider"
	flagProfile       = "--profile"
	flagProfileShort  = "-p"
	flagSearch        = "--search"
	flagEnable        = "--enable"
	flagDisable       = "--disable"
	flagIgnoreUser    = "--ignore-user-config"
	flagHookTrust     = "--dangerously-bypass-hook-trust"
	flagRemote        = "--remote"
)

// reserved are the settings of Codex 0.167.2 a launch's pair may not set beside the
// session's: every setting of the model providers, since a provider's other settings,
// such as supports_websockets or http_headers, change where and how Codex sends the
// requests; profile and profiles, which put a profile's settings over the session's;
// projects, whose trust_level Codex reads before it decides whether to load a
// repository's .codex/config.toml, which may turn apps on through features.connectors
// (codex-rs config/src/loader/mod.rs); responses_api_metadata, which adds the launch's
// values to the X-Codex-Turn-Metadata header of every model request; and the
// addresses of OpenAI and ChatGPT that no setting of the provider covers (codex-rs
// config/src/config_toml.rs). A pattern's * matches one or more characters other than
// a dot.
var reserved = []string{
	"model_providers",
	"profile",
	"profiles",
	"projects",
	"responses_api_metadata",
	"openai_base_url",
	"chatgpt_base_url",
	"experimental_realtime_*_base_url",
}

// skills are the settings of Codex 0.167.2 that change the skills Codex loads, which
// a composer places read-only below CODEX_HOME for a walled run: a launch's pair may
// not set one, a key under one or a key above one, such as cloud.
var skills = []string{"skills", "cloud.skills"}

// hookFeatures are the features of Codex 0.167.2 that decide whether the run's hooks
// run before each tool call: hooks, and codex_hooks, its legacy name, turn them off
// (codex-rs features/src/lib.rs:1468-1473, features/src/legacy.rs); with
// unified_exec_tty on, a shell started with a terminal takes later commands through
// write_stdin, which runs no hook. Hooks are on by default, and qory turns
// unified_exec_tty off in the config.toml it writes for the run, so a launch's pair,
// --enable or --disable may not set one, a key under one, such as
// features.hooks.enabled, or a key above one.
var hookFeatures = []string{"features.unified_exec_tty", "features.hooks", "features.codex_hooks"}

// connectors is the legacy name of the feature apps: Codex 0.167.2 reads
// features.connectors as features.apps, after apps, so connectors wins
// (codex-rs features/src/legacy.rs).
const (
	connectors = "features.connectors"
	apps       = "features.apps"
)

// checkArgs returns an error, up to an argument --, for each flag of Codex 0.167.2
// that changes one of keys, the settings the session passes, a setting of [reserved]
// or a feature of [hookFeatures]:
//   - --config or -c with a pair that sets one, as --config k=v, --config=k=v, -c k=v,
//     -ck=v or -c=k=v, where features.connectors counts as features.apps;
//   - --enable or --disable of a feature whose features.<name> is one of them, as
//     --enable x or --enable=x, where connectors counts as apps;
//   - --oss and --search;
//   - --config or -c with a pair that sets a setting of [skills];
//   - --ignore-user-config and --dangerously-bypass-hook-trust, each also as
//     <flag>=x, a form Codex 0.167.2 rejects;
//   - --remote, as --remote x and --remote=x;
//   - --local-provider, --profile and -p in every form: --profile x, --profile=x,
//     -p x, -px and -p=x.
//
// The error contains the flag and never the argument's value. For a pair whose value is
// an inline table, such as features={hooks=false}, it contains the key that the table
// sets, features.hooks ([checkPair]). TestCodexReadsTheFormsAsCodex0169Does pins the
// forms that Codex 0.169.0 reads in another way: quoted parts, other letter cases and
// spaces in a key, --enable a,b, a shortened long flag, -c -- and -- before -c.
func checkArgs(args, keys []string) error {
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		a := args[i]
		// value is the argument after a, the flag's value, which the loop skips.
		value := func() string {
			i++
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		switch {
		case a == flagConfig || a == flagShort:
			if err := checkPair(a, value(), keys); err != nil {
				return err
			}
		case strings.HasPrefix(a, flagConfig+"="):
			if err := checkPair(flagConfig, strings.TrimPrefix(a, flagConfig+"="), keys); err != nil {
				return err
			}
		case strings.HasPrefix(a, flagShort):
			if err := checkPair(flagShort, strings.TrimPrefix(strings.TrimPrefix(a, flagShort), "="), keys); err != nil {
				return err
			}
		case a == flagEnable || a == flagDisable || strings.HasPrefix(a, flagEnable+"=") || strings.HasPrefix(a, flagDisable+"="):
			flag, feature, attached := strings.Cut(a, "=")
			if !attached {
				feature = value()
			}
			if err := checkKey(flag, canonical("features."+feature), keys); err != nil {
				return err
			}
		case a == flagOSS || a == flagSearch:
			return flagRefused(a)
		case a == flagIgnoreUser || strings.HasPrefix(a, flagIgnoreUser+"="):
			return flagRefused(flagIgnoreUser)
		case a == flagHookTrust || strings.HasPrefix(a, flagHookTrust+"="):
			return hookTrustRefused()
		case a == flagRemote || strings.HasPrefix(a, flagRemote+"="):
			return remoteRefused()
		case a == flagLocalProvider || strings.HasPrefix(a, flagLocalProvider+"="):
			return flagRefused(flagLocalProvider)
		case a == flagProfile || strings.HasPrefix(a, flagProfile+"="):
			return flagRefused(flagProfile)
		case strings.HasPrefix(a, flagProfileShort):
			return flagRefused(flagProfileShort)
		}
	}
	return nil
}

// checkPair returns an error when pair, the value of flag, sets one of keys, a setting
// of [reserved], [skills] or [hookFeatures]. It checks each key that the pair sets
// first ([runtimes.PairKeys]), so that for a value that is an inline table, such as
// features={hooks=false}, the error contains the key the table sets, features.hooks.
// The pair's key comes last: it is above each key of its table, and a table replaces
// the settings below the key that earlier pairs set (codex-rs config/src/overrides.rs:64
// in 0.169.0).
func checkPair(flag, pair string, keys []string) error {
	for _, key := range runtimes.PairKeys(pair) {
		if err := checkKey(flag, canonical(key), keys); err != nil {
			return err
		}
	}
	return checkKey(flag, canonical(runtimes.PairKey(pair)), keys)
}

// checkKey returns an error when key, which flag sets, is one of keys, or a setting of
// [reserved], [skills] or [hookFeatures], a key under one or a key above one.
func checkKey(flag, key string, keys []string) error {
	if k, ok := runtimes.SessionKey(key, keys); ok {
		return keyRefused(flag, k)
	}
	for _, r := range reserved {
		if covers(r, key) {
			return keyRefused(flag, r)
		}
	}
	for _, r := range skills {
		if covers(r, key) {
			return fmt.Errorf("remove the %s that sets %s from the launch's arguments\nit changes the skills Codex loads, which the composer places below CODEX_HOME",
				accesskey.ShownName(flag, false), accesskey.ShownName(r, false))
		}
	}
	for _, r := range hookFeatures {
		if covers(r, key) {
			return hookFeatureRefused(flag, r)
		}
	}
	return nil
}

// canonical is key without the spaces around it, with features.connectors, or a key
// under it, as the same key under features.apps.
func canonical(key string) string {
	key = strings.TrimSpace(key)
	if key == connectors || strings.HasPrefix(key, connectors+".") {
		return apps + strings.TrimPrefix(key, connectors)
	}
	return key
}

// covers reports whether a pair of key sets the setting r: key is r, a key under it or
// a key it is under, comparing a * of r with one dotless part of one or more
// characters of key.
func covers(r, key string) bool {
	rs, ks := strings.Split(r, "."), strings.Split(key, ".")
	for i := range min(len(rs), len(ks)) {
		if !part(rs[i], ks[i]) {
			return false
		}
	}
	return true
}

// part reports whether the part of a key equals the part p of a setting, where a * in
// p matches one or more characters.
func part(p, k string) bool {
	before, after, star := strings.Cut(p, "*")
	if !star {
		return p == k
	}
	return len(k) > len(before)+len(after) && strings.HasPrefix(k, before) && strings.HasSuffix(k, after)
}

// keyRefused is the error for flag with a pair that sets k: the fix on the first line,
// the cause on the second.
func keyRefused(flag, k string) error {
	return fmt.Errorf("remove the %s that sets %s from the launch's arguments\nthe session sets that setting for Codex, or the setting changes where Codex sends its requests",
		accesskey.ShownName(flag, false), accesskey.ShownName(k, false))
}

// hookFeatureRefused is the error for flag with an argument that sets the feature r
// of [hookFeatures]: the fix on the first line, the cause on the second.
func hookFeatureRefused(flag, r string) error {
	return fmt.Errorf("remove the %s that sets %s from the launch's arguments\n"+
		"the setting can turn off the hooks Codex runs before each tool call, or make Codex run no hook for a command sent to a shell with a terminal",
		accesskey.ShownName(flag, false), accesskey.ShownName(r, false))
}

// flagRefused is the error for a flag that changes the model provider, web search or
// the settings as a whole: the fix on the first line, the cause on the second.
func flagRefused(flag string) error {
	return fmt.Errorf("remove %s from the launch's arguments\nit changes the model provider, web search or other settings the session sets for Codex",
		accesskey.ShownName(flag, false))
}

// hookTrustRefused is the error for --dangerously-bypass-hook-trust: the fix on the
// first line, the cause on the second.
func hookTrustRefused() error {
	return fmt.Errorf("remove %s from the launch's arguments\nit lets Codex run hooks that have no trust stored for them",
		flagHookTrust)
}

// remoteRefused is the error for --remote: the fix on the first line, the cause on the
// second.
func remoteRefused() error {
	return fmt.Errorf("remove %s from the launch's arguments\nit connects Codex to a remote app server, so the work runs outside the session",
		flagRemote)
}
