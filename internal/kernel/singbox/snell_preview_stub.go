//go:build !xboard_snell_preview

package singbox

import (
	"errors"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

var errSnellPreviewDisabled = errors.New("snell: preview build tag required")
func (s *SingBox) startSnellPreviewLocked(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error { return errSnellPreviewDisabled }
func (s *SingBox) reloadSnellPreviewLocked(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error { return errSnellPreviewDisabled }
func (s *SingBox) updateSnellPreviewLocked([]model.UserSpec) error { return errSnellPreviewDisabled }
func (s *SingBox) closeSnellPreviewUserLocked(string) error { return errSnellPreviewDisabled }
