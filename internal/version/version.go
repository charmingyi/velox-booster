package version

// Current holds the application semantic version.
// Overridden at build time via -ldflags "-X velox-booster/internal/version.Current=vX.Y.Z".
var Current = "v1.0.2"

// GitHubRepo is the upstream repository used for in-app update checks and releases.
const GitHubRepo = "charmingyi/velox-booster"
