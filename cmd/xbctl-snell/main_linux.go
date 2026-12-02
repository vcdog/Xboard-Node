//go:build linux && xboard_snell_preview

package main

import (
 "os"
 "github.com/cedar2025/xboard-node/internal/snellctl"
)
var buildRevision="development"
func main(){os.Exit(snellctl.Run(os.Args[1:],os.Stdout,os.Stderr,buildRevision))}
