package common

import (
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/shadow1ng/fscan/common/config"
	"github.com/shadow1ng/fscan/common/parsers"
)

/*
config_builder.go -

 FlagVars  Config  State
*/

// BuildConfig  FlagVars  Config  State
//
//	Parse() + BuildConfigFromFlags() + updateGlobalVariables()
func BuildConfig(fv *FlagVars, info *HostInfo) (*Config, *State, error) {
	// 1.  Config flag_config.go  BuildConfigFromFlags
	cfg := BuildConfigFromFlags(fv)

	// 2.  State
	state := NewState()

	// 3.
	if err := parseCredentials(fv, cfg); err != nil {
		return nil, nil, fmt.Errorf(": %w", err)
	}

	// 4. URL
	if err := parseTargets(fv, info, cfg, state); err != nil {
		return nil, nil, fmt.Errorf(": %w", err)
	}

	// 5.
	applyLogLevelFromConfig(fv)

	return cfg, state, nil
}

// =============================================================================
//
// =============================================================================

func parseCredentials(fv *FlagVars, cfg *Config) error {
	//
	usernames := parseUsernames(fv)
	if len(usernames) > 0 {
		for serviceName := range cfg.Credentials.Userdict {
			cfg.Credentials.Userdict[serviceName] = usernames
		}
	}

	//
	passwords := parsePasswords(fv)
	if len(passwords) > 0 {
		cfg.Credentials.Passwords = passwords
	}

	//
	pairs, err := parseUserPassPairs(fv)
	if err != nil {
		return err
	}
	if len(pairs) > 0 {
		cfg.Credentials.UserPassPairs = pairs
	}

	//
	hashValues, hashBytes, err := parseHashes(fv)
	if err != nil {
		return err
	}
	if len(hashValues) > 0 {
		cfg.Credentials.HashValues = hashValues
		cfg.Credentials.HashBytes = hashBytes
	}

	return nil
}

func parseUsernames(fv *FlagVars) []string {
	var usernames []string

	//
	if fv.Username != "" {
		for _, u := range strings.Split(fv.Username, ",") {
			u = strings.TrimSpace(u)
			if u != "" {
				usernames = append(usernames, u)
			}
		}
	}

	//
	if fv.UsersFile != "" {
		if lines, err := parsers.ReadLinesFromFile(fv.UsersFile); err == nil {
			usernames = append(usernames, lines...)
		}
	}

	//
	if fv.AddUsers != "" {
		for _, u := range strings.Split(fv.AddUsers, ",") {
			u = strings.TrimSpace(u)
			if u != "" {
				usernames = append(usernames, u)
			}
		}
	}

	return removeDuplicate(usernames)
}

func parsePasswords(fv *FlagVars) []string {
	var passwords []string

	//
	if fv.Password != "" {
		passwords = append(passwords, strings.Split(fv.Password, ",")...)
	}

	//
	if fv.PasswordsFile != "" {
		if lines, err := parsers.ReadLinesFromFile(fv.PasswordsFile); err == nil {
			passwords = append(passwords, lines...)
		}
	}

	//
	if fv.AddPasswords != "" {
		passwords = append(passwords, strings.Split(fv.AddPasswords, ",")...)
	}

	return removeDuplicate(passwords)
}

func parseUserPassPairs(fv *FlagVars) ([]config.CredentialPair, error) {
	var pairs []config.CredentialPair

	//
	if fv.Username != "" && fv.Password != "" &&
		!strings.Contains(fv.Username, ",") && !strings.Contains(fv.Password, ",") &&
		fv.UsersFile == "" && fv.PasswordsFile == "" && fv.UserPassFile == "" {
		pairs = append(pairs, config.CredentialPair{
			Username: strings.TrimSpace(fv.Username),
			Password: fv.Password,
		})
		return pairs, nil
	}

	//
	if fv.UserPassFile != "" {
		filePairs, err := parsers.ParseUserPassFile(fv.UserPassFile)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, filePairs...)
	}

	return pairs, nil
}

func parseHashes(fv *FlagVars) ([]string, [][]byte, error) {
	var hashValues []string
	var hashBytes [][]byte

	//
	if fv.HashValue != "" {
		hash := strings.TrimSpace(fv.HashValue)
		if len(hash) == 32 {
			hashValues = append(hashValues, hash)
			if hashByte, err := hex.DecodeString(hash); err == nil {
				hashBytes = append(hashBytes, hashByte)
			}
		}
	}

	//
	if fv.HashFile != "" {
		fileHashes, fileHashBytes, err := parsers.ParseHashFile(fv.HashFile)
		if err != nil {
			return nil, nil, err
		}
		hashValues = append(hashValues, fileHashes...)
		hashBytes = append(hashBytes, fileHashBytes...)
	}

	return hashValues, hashBytes, nil
}

// =============================================================================
//
// =============================================================================

func parseTargets(fv *FlagVars, info *HostInfo, cfg *Config, state *State) error {
	//  host:port
	ports := fv.Ports
	if info.Host != "" && strings.Contains(info.Host, ":") {
		if _, portStr, err := net.SplitHostPort(info.Host); err == nil {
			if port, portErr := strconv.Atoi(portStr); portErr == nil && port >= 1 && port <= 65535 {
				//  host:port
				state.SetHostPorts([]string{info.Host})
				ports = "" //
			}
		}
	}

	//  URL
	urls := parseURLs(fv)
	if len(urls) > 0 {
		state.SetURLs(urls)
		if info.URL == "" && len(urls) == 1 {
			info.URL = urls[0]
		}
	}

	//
	if ports != "" {
		cfg.Target.Ports = ports
	}

	return nil
}

func parseURLs(fv *FlagVars) []string {
	var urls []string

	//  URL
	if fv.TargetURL != "" {
		for _, u := range strings.Split(fv.TargetURL, ",") {
			u = strings.TrimSpace(u)
			if u != "" {
				urls = append(urls, normalizeURL(u))
			}
		}
	}

	//
	if fv.URLsFile != "" {
		if lines, err := parsers.ReadLinesFromFile(fv.URLsFile); err == nil {
			for _, line := range lines {
				urls = append(urls, normalizeURL(line))
			}
		}
	}

	return removeDuplicate(urls)
}

func normalizeURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return rawURL
	}
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return "http://" + rawURL
	}
	return rawURL
}

// =============================================================================
//
// =============================================================================

func applyLogLevelFromConfig(fv *FlagVars) {
	if fv.LogLevel == "" {
		return
	}
	//  applyLogLevel
	applyLogLevel()
}

// =============================================================================
//
// =============================================================================

func removeDuplicate(old []string) []string {
	if len(old) <= 1 {
		return old
	}

	temp := make(map[string]struct{}, len(old))
	result := make([]string, 0, len(old))

	for _, item := range old {
		if _, exists := temp[item]; !exists {
			temp[item] = struct{}{}
			result = append(result, item)
		}
	}

	return result
}

// =============================================================================
//  BuildConfigFromFlags  flag_config.go
// =============================================================================

// BuildConfigFromFlags  flag_config.go
