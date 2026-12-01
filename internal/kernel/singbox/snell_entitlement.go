//go:build xboard_snell_preview

package singbox

import (
	"errors"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
	snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

// ApplySnellPreviewEntitlements applies an already authenticated synthetic
// panel snapshot to the local preview. Caller supplies billed byte totals,
// including rate adjustments, and must have filtered group membership.
// This is not a network RPC or polling loop. No real panel can invoke it yet.
func(s *SingBox) ApplySnellPreviewEntitlements(now time.Time,rows []snellcfg.Entitlement)error{
	eligible,err:=snellcfg.EligibleEntitlements(now,rows)
	if err!=nil{return err}
	users:=make([]model.UserSpec,0,len(eligible))
	for _,r:=range eligible{
		id:=int(r.User.ID)
		if id<=0||int64(id)!=r.User.ID{return errors.New("snell: invalid user ID range")}
		users=append(users,model.UserSpec{ID:id,UUID:r.User.UUID,SpeedLimit:r.SpeedLimit,DeviceLimit:r.DeviceLimit})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.box==nil||s.nodeConfig==nil||s.nodeConfig.Protocol!="snell"||s.nodeConfig.SnellPreview==nil{
		return errors.New("snell: local preview not running")
	}
	if err=s.updateSnellPreviewLocked(users);err!=nil{return err}
	s.users=append([]model.UserSpec(nil),users...)
	return nil
}
