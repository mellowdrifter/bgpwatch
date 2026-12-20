package server

import (
	"maps"
	"runtime/debug"
	"strings"
	"sync"
)

const ownModulePrefix = "github.com/mellowdrifter/"

// BuildVersion can be overridden at link time via:
// -ldflags "-X github.com/mellowdrifter/bgpwatch/internal/server.BuildVersion=vX.Y.Z"
var BuildVersion string

var (
	buildVersionsOnce sync.Once
	cachedVersion     string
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
	})
	return cachedVersion, maps.Clone(cachedModules)
}
