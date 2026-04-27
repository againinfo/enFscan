package portfinger

import (
	"encoding/hex"
	"strconv"
)

// DecodePattern
func DecodePattern(s string) ([]byte, error) {
	b := []byte(s)
	var result []byte

	for i := 0; i < len(b); {
		if b[i] == '\\' && i+1 < len(b) {
			//
			switch b[i+1] {
			case 'x':
				//  \xNN
				if i+3 < len(b) {
					if hexStr := string(b[i+2 : i+4]); isValidHex(hexStr) {
						if decoded, err := hex.DecodeString(hexStr); err == nil {
							result = append(result, decoded...)
							i += 4
							continue
						}
					}
				}
			case 'a':
				result = append(result, '\a')
				i += 2
				continue
			case 'f':
				result = append(result, '\f')
				i += 2
				continue
			case 't':
				result = append(result, '\t')
				i += 2
				continue
			case 'n':
				result = append(result, '\n')
				i += 2
				continue
			case 'r':
				result = append(result, '\r')
				i += 2
				continue
			case 'v':
				result = append(result, '\v')
				i += 2
				continue
			case '\\':
				result = append(result, '\\')
				i += 2
				continue
			default:
				//  \NNN
				if i+1 < len(b) && b[i+1] >= '0' && b[i+1] <= '7' {
					octalStr := ""
					j := i + 1
					for j < len(b) && j < i+4 && b[j] >= '0' && b[j] <= '7' {
						octalStr += string(b[j])
						j++
					}
					// 16int8\377=255int8
					if octal, err := strconv.ParseInt(octalStr, 8, 16); err == nil && octal <= 255 {
						result = append(result, byte(octal))
						i = j
						continue
					}
				}
			}
		}

		//
		result = append(result, b[i])
		i++
	}

	return result, nil
}

// DecodeData
func DecodeData(s string) ([]byte, error) {
	//
	if len(s) > 0 && (s[0] == '"' || s[0] == '\'') {
		s = s[1:]
	}
	if len(s) > 0 && (s[len(s)-1] == '"' || s[len(s)-1] == '\'') {
		s = s[:len(s)-1]
	}

	return DecodePattern(s)
}

// isValidHex
func isValidHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return len(s) == 2
}
