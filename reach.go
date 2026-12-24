package main

import (
	"os"

	"github.com/cplieger/go/filesafe"
)

// identityReachMsg warns of a key file that everybody can reach, or whose reach
// cannot be shown. A user or group its mode or access-control list admits is the
// operator's choice and logs nothing, and no reach fails the pass.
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
