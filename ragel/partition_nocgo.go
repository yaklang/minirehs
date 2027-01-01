//go:build !cgo

package ragel

type partitionPlanNative struct{}
type partitionPartsBuf []struct{}

func buildPartitionPlanNative(*PartitionPlan) *partitionPlanNative { return nil }

func (c *boundaryState) advanceClosedNative([]byte, int, *partitionPartsBuf) bool { return false }
