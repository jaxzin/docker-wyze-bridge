// wyzeurl reads the camera list of the Wyze account whose login the running
// bridge saved. Read-only: it reuses that saved login, never logs in, never
// refreshes the token, never writes the state file.
//
//	wyzeurl <state-dir> <camera-nickname>
//
// prints one camera's TUTK address (wyze://...) on stdout. The output contains
// camera keys. Pipe it; do not print it.
//
//	wyzeurl --list <state-dir>
//
// prints one line per camera on the account: product model, a TAB, nickname.
// No keys, addresses or MACs. Cameras without a nickname are left out.
//
// Exit: 0 printed, 1 error, 2 usage, 3 camera has no TUTK address (GW_DUO;
// the single-camera mode only).
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/IDisposable/docker-wyze-bridge/internal/wyzeapi"
	"github.com/rs/zerolog"
)

const usage = "usage: wyzeurl <state-dir> <camera-nickname> | wyzeurl --list <state-dir>"

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if os.Args[1] == "--list" {
		cams := cameras(os.Args[2])
		writeList(os.Stdout, cams)
		return
	}
	cams := cameras(os.Args[1])
	want := strings.ToLower(os.Args[2])
	for _, cam := range cams {
		if strings.ToLower(cam.Nickname) == want || strings.ToLower(cam.Name) == want {
			if cam.LanIP == "" || cam.P2PID == "" || cam.ENR == "" {
				// Exit 3: the camera exists but has no TUTK address (e.g. the
				// Gwell-based GW_DUO). wyzectl reports this as "unsupported".
				fmt.Fprintf(os.Stderr, "wyzeurl: %s (model=%s) has no TUTK address, id or key\n", os.Args[2], cam.Model)
				os.Exit(3)
			}
			fmt.Fprintf(os.Stderr, "wyzeurl: found %s model=%s dtls=%v\n", os.Args[2], cam.Model, cam.DTLS)
			fmt.Println(cam.StreamURL("hd"))
			return
		}
	}
	fmt.Fprintln(os.Stderr, "wyzeurl: no camera with that name")
	os.Exit(1)
}

// cameras reads the account's camera list with the login saved in dir, or
// exits 1.
func cameras(dir string) []wyzeapi.CameraInfo {
	log := zerolog.Nop()
	state, err := wyzeapi.LoadState(dir, log)
	if err != nil || state == nil || state.Auth == nil {
		fmt.Fprintln(os.Stderr, "wyzeurl: no saved login in state dir")
		os.Exit(1)
	}
	c := wyzeapi.NewClient(wyzeapi.Credentials{}, "wyzeurl", log)
	c.SetAuth(state.Auth)
	if c.NeedsRefresh() {
		fmt.Fprintln(os.Stderr, "wyzeurl: saved token is near expiry; not refreshing it from here")
		os.Exit(1)
	}
	cams, err := c.GetCameraList()
	if err != nil {
		fmt.Fprintln(os.Stderr, "wyzeurl: camera list failed")
		os.Exit(1)
	}
	return cams
}

// writeList prints "model<TAB>nickname" per camera and nothing else. Tabs and
// line breaks inside a field become spaces, so each camera is one line with
// one TAB.
func writeList(w io.Writer, cams []wyzeapi.CameraInfo) {
	for _, cam := range cams {
		nick := oneLine(cam.Nickname)
		if strings.TrimSpace(nick) == "" {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\n", oneLine(cam.Model), nick)
	}
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, s)
}
