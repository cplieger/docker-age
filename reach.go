package main

import (
	"log/slog"
	"os"

	"github.com/cplieger/go/filesafe"
)

// The warnings for a reach beyond the owner, or one that cannot be shown. Who
// can reach the key file or a target folder is the operator's call, set by its
// mode or the access-control list its folder passes on, so each is a warning and
// never fails the pass.
const (
	identityReachMsg = "identity.reach_wide"
	targetReachMsg   = "target.folder.reach_wide"
)

// reachOrUnproven is who besides its owner can reach the file or folder f is
// open on, nil for the owner alone. A reach filesafe cannot read is unproven.
func reachOrUnproven(f *os.File) *filesafe.Reach {
	reach, err := filesafe.ReachOf(f)
	if err != nil {
		return &filesafe.Reach{Kind: filesafe.ReachUnproven}
	}
	return reach
}

// warnTargetReach logs targetReachMsg once when principals besides its owner
// can reach the folder root is open on, or that reach cannot be shown, naming
// the target, never its path.
func warnTargetReach(root *os.Root, name targetName) {
	reach := &filesafe.Reach{Kind: filesafe.ReachUnproven}
	if dir, err := root.Open("."); err == nil {
		reach = reachOrUnproven(dir)
		_ = dir.Close()
	}
	if reach != nil {
		slog.Warn(targetReachMsg, "target", name, "reach", reach.String())
	}
}
