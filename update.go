package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/mod/semver"
)

const releaseAPI = "https://api.github.com/repos/sbabicz-labs/tlstrail/releases/latest"

type updateInfo struct {
	Text, URL string
	Failed    bool
}

func checkUpdate(ctx context.Context) updateInfo {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", releaseAPI, nil)
	if err != nil {
		return updateInfo{Text: "Cannot build release request.", Failed: true}
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
	req.Header.Set("User-Agent", "tlstrail")
	resp, err := publicClient.Do(req)
	if err != nil {
		return updateInfo{Text: "Cannot reach GitHub Releases. Try again later.", Failed: true}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0") {
		return updateInfo{Text: "GitHub's release check is rate limited. Try again later.", Failed: true}
	}
	if resp.StatusCode != 200 {
		return updateInfo{Text: fmt.Sprintf("Cannot check GitHub Releases (HTTP %d).", resp.StatusCode), Failed: true}
	}
	var r struct {
		Tag               string `json:"tag_name"`
		Draft, Prerelease bool
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10+1))
	if err != nil || len(data) > 256<<10 || json.Unmarshal(data, &r) != nil || r.Draft || r.Prerelease ||
		len(r.Tag) > 64 || !semver.IsValid(r.Tag) || semver.Canonical(r.Tag) != r.Tag || semver.Prerelease(r.Tag) != "" {
		return updateInfo{Text: "GitHub did not return a valid stable release.", Failed: true}
	}
	if semver.Compare(r.Tag, "v"+version) <= 0 {
		return updateInfo{Text: "No newer stable release found. Running v" + version + "."}
	}
	return updateInfo{Text: "TLS Trail " + r.Tag + " is available. Running v" + version + ".",
		URL: "https://github.com/sbabicz-labs/tlstrail/releases/tag/" + r.Tag}
}
