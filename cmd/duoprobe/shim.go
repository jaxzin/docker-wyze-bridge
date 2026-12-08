// shim.go: the minimum of cmd/gwell-proxy/wyzeshim.go that duoprobe
// needs, copied rather than shared so the proxy stays untouched.
//
// Errors returned from here never carry the URL, the deviceId or the
// response body: callers print only fixed stage strings, and the shim's
// query strings and bodies can contain identifiers.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

var errShim = errors.New("shim request failed")

// shimStatusError carries only the HTTP status code (safe to print).
type shimStatusError int

func (e shimStatusError) Error() string { return "shim http status" }

// shimReason renders a shim error as a fixed, printable string.
func shimReason(err error) string {
	var se shimStatusError
	if errors.As(err, &se) {
		return "http-" + strconv.Itoa(int(se))
	}
	return "unreachable-or-bad-json"
}

type shimClient struct {
	baseURL  string
	deadline time.Time
	http     *http.Client
}

type shimDeviceInfo struct {
	CameraID   string `json:"cameraId"`
	StreamName string `json:"streamName"`
	LanIP      string `json:"lanIp"`
}

type shimAccessCredential struct {
	AccessID    string `json:"accessId"`
	AccessToken string `json:"accessToken"`
}

func newShimClient(baseURL string, deadline time.Time) *shimClient {
	return &shimClient{
		baseURL:  baseURL,
		deadline: deadline,
		// No redirects: the shim never redirects, and following one
		// could carry the request (and the token reply) elsewhere.
		http: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
}

// cameraList returns the MACs the bridge lists for Gwell P2P.
func (c *shimClient) cameraList() ([]string, error) {
	var out []string
	if err := c.getJSON("/Camera/CameraList", &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *shimClient) deviceInfo(mac string) (*shimDeviceInfo, error) {
	var out shimDeviceInfo
	if err := c.getJSON("/Camera/DeviceInfo?deviceId="+url.QueryEscape(mac), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// cameraToken asks the bridge to mint a Gwell access credential (the
// bridge makes the Wyze Mars call). Nothing is cached or written.
func (c *shimClient) cameraToken(mac string) (*shimAccessCredential, error) {
	var out shimAccessCredential
	if err := c.getJSON("/Camera/CameraToken?deviceId="+url.QueryEscape(mac), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *shimClient) getJSON(path string, out interface{}) error {
	ctx, cancel := context.WithDeadline(context.Background(), clampDeadline(c.deadline, 10*time.Second))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return errShim
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return errShim
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return shimStatusError(resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return errShim
	}
	return nil
}

// clampDeadline returns now+step, or the overall deadline if sooner.
func clampDeadline(overall time.Time, step time.Duration) time.Time {
	d := time.Now().Add(step)
	if overall.Before(d) {
		return overall
	}
	return d
}
