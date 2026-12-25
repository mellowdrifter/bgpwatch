package server

import (
	"maps"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
)

const ownModulePrefix = "github.com/mellowdrifter/"

// BuildVersion can be overridden at link time via:
// -ldflags "-X github.com/mellowdrifter/bgpwatch/internal/server.BuildVersion=vX.Y.Z"
var BuildVersion string

// BuildCommit can be overridden at link time via:
// -ldflags "-X github.com/mellowdrifter/bgpwatch/internal/server.BuildCommit=<sha>"
var BuildCommit string

var (
	buildVersionsOnce sync.Once
	cachedVersion     string
	cachedCommit      string
	cachedModules     map[string]string
)

func extractBuildVersions(bi *debug.BuildInfo, override string) (string, map[string]string) {
	mainVersion := override
	if mainVersion == "" && bi != nil && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		mainVersion = bi.Main.Version
	}
	if mainVersion == "" && bi != nil {
		var rev string
		var modified bool
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				modified = s.Value == "true"
			}
		}
		if len(rev) > 7 {
			rev = rev[:7]
		}
		if rev != "" {
			mainVersion = rev
			if modified {
				mainVersion += "-dirty"
			}
		}
	}
	if mainVersion == "" {
		mainVersion = "dev"
	}

	mods := map[string]string{
		"bgpwatch": mainVersion,
	}
	if bi != nil {
		for _, dep := range bi.Deps {
			if !strings.HasPrefix(dep.Path, ownModulePrefix) {
				continue
			}
			ver := dep.Version
			if dep.Replace != nil && dep.Replace.Version != "" {
				ver = dep.Replace.Version
			}
			name := strings.TrimPrefix(dep.Path, ownModulePrefix)
			mods[name] = ver
		}
	}

	return mainVersion, mods
}

func runningBuildVersions() (string, map[string]string) {
	buildVersionsOnce.Do(func() {
		bi, _ := debug.ReadBuildInfo()
		cachedVersion, cachedModules = extractBuildVersions(bi, BuildVersion)
		cachedCommit = BuildCommit
		if cachedCommit == "" && bi != nil {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" && s.Value != "" {
					if len(s.Value) > 7 {
						cachedCommit = s.Value[:7]
					} else {
						cachedCommit = s.Value
					}
					break
				}
			}
		}
		if cachedCommit == "" {
			cachedCommit = "unknown"
		}
	})
	return cachedVersion, maps.Clone(cachedModules)
}

// BuildInfo returns the running service version, short commit SHA, and Go runtime version.
func BuildInfo() (version, commit, goVersion string) {
	version, _ = runningBuildVersions()
	return version, cachedCommit, runtime.Version()
}
