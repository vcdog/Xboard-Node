//go:build linux && xboard_snell_preview

package main

import (
 "github.com/cedar2025/xboard-node/internal/snellconfig"
)

const defaultConfig=snellconfig.DefaultConfig
type settings=snellconfig.Settings
var load=snellconfig.Load
var loadMode=snellconfig.LoadMode
var validateDir=snellconfig.ValidateDir
var readPrivate=snellconfig.ReadPrivate
