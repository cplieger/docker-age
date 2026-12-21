package main

import (
	"os"

	"github.com/cplieger/go/filesafe"
)

// identityReachMsg warns of a key file that users or groups besides its owner
// can reach, or whose reach cannot be shown. Who can reach it is the operator's
// call, set by its mode or the access-control list its folder passes on, so it
// is a warning and never fails the pass.
const identityReachMsg = "identity.reach_wide"

// reachOrUnproven is who besides its owner can reach the file f is open on, nil
// for the owner alone. A reach filesafe cannot read is unproven.
func reachOrUnproven(f *os.File) *filesafe.Reach {
	reach, err := filesafe.ReachOf(f)
	if err != nil {
		return &filesafe.Reach{Kind: filesafe.ReachUnproven}
	}
	return reach
}
