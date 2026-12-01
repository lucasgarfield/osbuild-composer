package sbom

import (
	"net/url"
	"strings"
)

// homepageURL preserves project selectors (e.g. cgit's ?p=project.git).
// For authenticated or signed URLs use the stricter download URL policy.
func homepageURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" {
		return ""
	}
	u.Fragment = ""
	if u.User != nil {
		return metadataURL(raw)
	}
	// Inspect both query separators without rewriting the public homepage.
	q, err := url.ParseQuery(strings.ReplaceAll(u.RawQuery, ";", "&"))
	if err != nil {
		return metadataURL(raw)
	}
	for k := range q {
		key := strings.ToLower(k)
		switch key {
		case "sig", "key", "api_key", "apikey", "auth":
			return metadataURL(raw)
		}
		for _, sensitive := range []string{"token", "secret", "password", "signature", "credential", "x-amz-", "x-goog-"} {
			if strings.Contains(key, sensitive) {
				return metadataURL(raw)
			}
		}
	}
	return u.String()
}

// metadataURL retains public provenance, not credentials. Only carry known
// mirror-selection query fields; signed download URLs often include tokens.
func metadataURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" {
		return ""
	}
	u.User = nil
	u.Fragment = ""
	q := u.Query()
	for k := range q {
		switch k {
		case "repo", "arch", "releasever":
		default:
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	u.ForceQuery = false
	return u.String()
}
