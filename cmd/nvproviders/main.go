// nvproviders prints, per camera, which transports Wyze lists for it
// (device_params.p2p.providers). Read-only: reuses the bridge's saved
// login, never logs in, refreshes or writes. Prints no keys, IDs or
// addresses.
//
// Usage: nvproviders <state-dir>
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/IDisposable/docker-wyze-bridge/internal/wyzeapi"
	"github.com/rs/zerolog"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: nvproviders <state-dir>")
		os.Exit(2)
	}
	log := zerolog.Nop()
	state, err := wyzeapi.LoadState(os.Args[1], log)
	if err != nil || state == nil || state.Auth == nil {
		fmt.Fprintln(os.Stderr, "nvproviders: no saved login in state dir")
		os.Exit(1)
	}
	c := wyzeapi.NewClient(wyzeapi.Credentials{}, "nvproviders", log)
	c.SetAuth(state.Auth)
	if c.NeedsRefresh() {
		fmt.Fprintln(os.Stderr, "nvproviders: saved token is near expiry; not refreshing it from here")
		os.Exit(1)
	}
	cams, err := c.GetCameraProviders()
	if err != nil {
		fmt.Fprintln(os.Stderr, "nvproviders: device list failed")
		os.Exit(1)
	}
	for _, cam := range cams {
		fmt.Printf("%s model=%s fw=%s p2p_type=%d providers=%v\n  p2p fields: %s\n  param fields: %s\n",
			cam.Nickname, cam.Model, cam.Firmware, cam.P2PType, cam.Providers,
			strings.Join(cam.P2PKeys, ","), strings.Join(cam.ParamKeys, ","))
	}
}
