package WebScan

import (
	"crypto/md5" //nolint:gosec // G501: MD5
	"fmt"

	"github.com/shadow1ng/fscan/webscan/fingerprint"
)

// CheckDatas HTTP
type CheckDatas struct {
	Body    []byte                    //
	Headers string                    //
	Favicon fingerprint.FaviconHashes // Favicon hashmmh3 + MD5
}

// InfoCheck URL
func InfoCheck(URL string, CheckData *[]CheckDatas) []string {
	var matchedInfos []string

	//
	for _, data := range *CheckData {
		//  (272)
		matchedInfos = append(matchedInfos, matchByRegex(data)...)

		// MD5 (30)
		if md5Name := matchByMd5(data.Body); md5Name != "" {
			matchedInfos = append(matchedInfos, md5Name)
		}

		// FingerprintHub (3139)
		// favicon hashmatcher
		enhanced := fingerprint.MatchEnhancedFingerprints(data.Body, data.Headers, data.Favicon)
		matchedInfos = append(matchedInfos, enhanced...)

		//
		versions := fingerprint.ExtractVersions(string(data.Body), data.Headers)
		for _, v := range versions {
			matchedInfos = append(matchedInfos, fmt.Sprintf("%s/%s", v.Name, v.Version))
		}
	}

	//
	matchedInfos = removeDuplicateElement(matchedInfos)

	//  WebTitle

	return matchedInfos
}

// matchByRegex
func matchByRegex(data CheckDatas) []string {
	var matched []string

	for _, rule := range fingerprint.RuleDatas {
		//
		if rule.Compiled == nil {
			continue
		}

		//
		var isMatch bool
		switch rule.Type {
		case "code":
			isMatch = rule.Compiled.MatchString(string(data.Body))
		default:
			isMatch = rule.Compiled.MatchString(data.Headers)
		}

		if isMatch {
			matched = append(matched, rule.Name)
		}
	}

	return matched
}

// matchByMd5 MD5
func matchByMd5(body []byte) string {
	//nolint:gosec // G401: MD5
	contentMd5 := fmt.Sprintf("%x", md5.Sum(body))

	for _, md5Info := range fingerprint.Md5Datas {
		if contentMd5 == md5Info.Md5Str {
			return md5Info.Name
		}
	}

	return ""
}

// removeDuplicateElement
func removeDuplicateElement(items []string) []string {
	//
	result := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))

	// map
	for _, item := range items {
		if _, exists := seen[item]; !exists {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}

	return result
}
