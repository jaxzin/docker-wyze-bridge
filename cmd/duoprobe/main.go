// Command duoprobe is a diagnostic: by default READ-ONLY, it reads one
// Gwell camera's GDM settings model with command 0xB7 and prints three
// night-vision values.
//
// Guarded write mode, only with BOTH --set-nightview N and
// --if-current M (see writeFlow): read ProWritable; unless nightViewMode
// is exactly the integer M, stop with precondition-failed having sent
// nothing more; else send exactly one 0xAE writing N to
// ProWritable.videoSetting.setVal.nightViewMode (the only writable
// path, a constant in write.go), wait for its ACK and the 0xAF reply,
// ACK the 0xAF, then read once more and compare. Without both flags the
// 0xAE builder is unreachable and everything below holds unchanged.
//
// It reuses the gwell-proxy's sources of truth (the bridge's loopback
// shim for the camera list and a freshly minted access token; server
// discovery from the gwell package) and duplicates connect, certify and
// initInfo here so the gwell package and the proxy stay untouched.
//
// What it sends, in order, and nothing else:
//
//	ListFrmRequest to the gwell package's list servers (inside
//	gwell.DiscoverServersOrFallback); DetectReq to candidate P2P servers
//	until one answers (as the proxy does when it has no cached server);
//	one CertifyReq (0x0C); one
//	InitInfoMsg (0xA6); then, unless --handshake-only, exactly one 0xB7
//	read request, plus the ACKs the protocol requires for what arrives
//	(24-byte 0x70/0x02 per fragment; a 32-byte bit-20 ACK only for a
//	0xB8 frame; any other frame that asks for an ACK is logged as
//	ack-withheld and not answered).
//
// In read mode it never puts any sub-type other than 0xB7 (request) or
// 0xB8 (ACK) in byte [1] of a 0x7E frame it sends after initInfo; write
// mode adds exactly one 0xAE (request) and 0xAF (ACK only for the
// reply). It has no builder for 0xAC, subscribe (0xB0), CALLING (0xA4)
// or MTP, never resends, and never reads or writes STATE_DIR or any
// token cache.
//
// Output never contains tokens, keys, device/session/account IDs, MACs
// or server addresses.
//
// UNVERIFIED: running next to a live gwell-proxy. The token step asks
// the bridge's /Camera/CameraToken, which mints a fresh Mars credential
// for the camera (the proxy itself only mints on its own reconnect,
// after its previous session is gone, cmd/gwell-proxy/main.go:322-337),
// and the probe then certifies a second terminal session. Whether the
// re-mint leaves the proxy's credential valid, and whether the P2P
// server keeps the proxy's session when a second terminal certifies, are
// server-side behaviours this code cannot guarantee and that have not
// been exercised. For the first live run, either point the probe at a
// camera the proxy is not streaming, or use a non-critical camera and
// watch the proxy for a reconnect or stream drop; record the result
// here.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
)

const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2

	leafProWritable = "ProWritable"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	shimURL       string
	camera        string
	leaf          string
	handshakeOnly bool
	timeout       time.Duration
	keys          bool

	// Guarded write mode: write is true only when BOTH --set-nightview
	// and --if-current were given and valid.
	write     bool
	setNV     int64
	ifCurrent int64
}

func parseArgs(args []string, stderr io.Writer) (*options, bool) {
	o := &options{}
	var setStr, ifStr string
	fs := flag.NewFlagSet("duoprobe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.shimURL, "shim-url", "", "loopback URL of the bridge's wyze shim, e.g. http://127.0.0.1:5080/internal/wyze")
	fs.StringVar(&o.camera, "camera", "", "camera stream name (normalized nickname) or MAC, matched exactly")
	fs.StringVar(&o.leaf, "leaf", "", `GDM leaf to read: "" (full model) or "ProWritable"`)
	fs.BoolVar(&o.handshakeOnly, "handshake-only", false, "stop after certify + initInfo; send no 0xB7")
	fs.DurationVar(&o.timeout, "timeout", 15*time.Second, "bound on total runtime (1s..120s)")
	fs.BoolVar(&o.keys, "keys", false, "also print sorted JSON key NAMES (no values) at the top two levels")
	fs.StringVar(&setStr, "set-nightview", "", "WRITE mode: new nightViewMode (0..0x0202, byte0 Pan Cam, byte1 Fixed Cam, each 0 auto/1 off/2 on); requires --if-current")
	fs.StringVar(&ifStr, "if-current", "", "WRITE mode: required current nightViewMode; nothing is written unless the read value is exactly this")
	fs.Usage = func() {
		fmt.Fprintln(stderr, `usage: duoprobe --shim-url URL --camera "NICKNAME OR MAC" [--leaf ""|ProWritable] [--handshake-only] [--timeout 15s] [--keys]`)
		fmt.Fprintln(stderr, `       duoprobe --shim-url URL --camera "NICKNAME OR MAC" --set-nightview N --if-current M [--timeout 15s] [--keys]`)
		fmt.Fprintln(stderr, "read: exit 0 read ok (or handshake ok), 1 failed (stage printed), 2 usage")
		fmt.Fprintln(stderr, "write: exit 0 only if the 0xAF reply is success and the re-read equals N; 1 otherwise (stage printed); 2 usage")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return nil, false
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	bad := func(msg string) (*options, bool) {
		fmt.Fprintln(stderr, "duoprobe: "+msg)
		fs.Usage()
		return nil, false
	}
	if fs.NArg() != 0 {
		return bad("unexpected positional arguments")
	}
	if o.shimURL == "" || o.camera == "" {
		return bad("--shim-url and --camera are required")
	}
	u, err := url.Parse(o.shimURL)
	if err != nil || u.Scheme != "http" || u.RawQuery != "" || u.User != nil {
		return bad("--shim-url must be a plain http URL")
	}
	switch u.Hostname() {
	case "127.0.0.1", "::1", "localhost":
	default:
		return bad("--shim-url must be loopback (the shim only answers loopback)")
	}
	o.shimURL = strings.TrimRight(o.shimURL, "/")
	if o.leaf != "" && o.leaf != leafProWritable {
		return bad(`--leaf must be "" or "ProWritable"`)
	}
	if o.timeout < time.Second || o.timeout > 120*time.Second {
		return bad("--timeout must be between 1s and 120s")
	}
	if given["set-nightview"] != given["if-current"] {
		return bad("--set-nightview and --if-current must be given together")
	}
	if given["set-nightview"] {
		var ok1, ok2 bool
		o.setNV, ok1 = parseNightView(setStr)
		o.ifCurrent, ok2 = parseNightView(ifStr)
		if !ok1 || !ok2 {
			return bad("--set-nightview/--if-current must be 0..0x0202 with each byte 0, 1 or 2 (decimal or 0x hex)")
		}
		if o.handshakeOnly {
			return bad("--handshake-only cannot be combined with --set-nightview")
		}
		if given["leaf"] && o.leaf != leafProWritable {
			return bad(`write mode reads leaf "ProWritable" only`)
		}
		o.leaf = leafProWritable
		o.write = true
	}
	return o, true
}

// probe holds per-run state. Never print any of its ID fields.
type probe struct {
	out      io.Writer
	opt      *options
	deadline time.Time

	conn        net.Conn
	token       *gwell.AccessToken
	pwdKey      *gwell.RC5Key
	cert        *gwell.CertifyResult
	routingID   uint64
	devTID      uint64
	sqnum       uint32
	stage       string
	readSqnum   uint32
	readsSent   int  // 0xB7s sent: at most 1, or 2 once a 0xAE went out
	b7Acked     bool // the current 0xB7 was ACKed
	readDone    bool // the current 0xB7's 0xB8 was reported
	prefix      string
	lastNV      nvReport
	reassembler *reassembler

	// Write mode only.
	sentAE  bool
	aeSqnum uint32
	aeMsgID uint32
	aeAcked bool
	afDone  bool
	afResp  writeResp
}

type stageError struct {
	stage, reason string
}

func (e *stageError) Error() string { return e.stage + ": " + e.reason }

func (p *probe) fail(reason string) error { return &stageError{p.stage, reason} }

func (p *probe) say(format string, a ...interface{}) {
	fmt.Fprintf(p.out, format+"\n", a...)
}

func run(args []string, stdout, stderr io.Writer) (code int) {
	// The gwell package logs device names, TIDs, session IDs and server
	// addresses. Silence it before anything else.
	log.SetOutput(io.Discard)
	// A panic value or trace could carry IDs: print a fixed string only.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(stdout, "FAIL stage=panic reason=internal")
			code = exitFail
		}
	}()

	opt, ok := parseArgs(args, stderr)
	if !ok {
		return exitUsage
	}
	if opt.write {
		fmt.Fprintf(stdout, "mode=write path=nightViewMode set=%d if_current=%d\n", opt.setNV, opt.ifCurrent)
	}
	p := &probe{
		out:         stdout,
		opt:         opt,
		deadline:    time.Now().Add(opt.timeout),
		pwdKey:      gwell.NewPasswordKey(),
		sqnum:       1,
		reassembler: newReassembler(),
	}
	defer func() {
		if p.conn != nil {
			p.conn.Close()
		}
	}()
	if err := p.runStages(); err != nil {
		var se *stageError
		if errors.As(err, &se) {
			p.say("FAIL stage=%s reason=%s", se.stage, se.reason)
		} else {
			p.say("FAIL stage=%s reason=internal", p.stage)
		}
		return exitFail
	}
	return exitOK
}

func (p *probe) runStages() error {
	mac, err := p.resolveCamera()
	if err != nil {
		return err
	}
	if err := p.fetchToken(mac); err != nil {
		return err
	}
	if err := p.connect(); err != nil {
		return err
	}
	if err := p.certify(); err != nil {
		return err
	}
	if err := p.initInfo(mac); err != nil {
		return err
	}
	if p.opt.handshakeOnly {
		p.stage = "done"
		p.say("stage=done handshake-only ok")
		return nil
	}
	return p.afterHandshake()
}

// afterHandshake is the read (default) or the guarded write flow. The
// write flow is reachable only when parseArgs set opt.write.
func (p *probe) afterHandshake() error {
	if p.opt.write {
		return p.writeFlow()
	}
	return p.readModel()
}

// ---------------------------------------------------------------------
// shim: camera resolution and token
// ---------------------------------------------------------------------

var nameCleanRE = regexp.MustCompile(`[^\w\-]+`) // as internal/wyzeapi/models.go:233

// normalizeName mirrors CameraInfo.NormalizedName (models.go:236) so a
// Wyze nickname like "Back Yard" matches stream name "back_yard".
func normalizeName(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), " ", "_")
	return strings.ToLower(nameCleanRE.ReplaceAllString(s, ""))
}

func (p *probe) resolveCamera() (string, error) {
	p.stage = "shim"
	shim := newShimClient(p.opt.shimURL, p.deadline)
	ids, err := shim.cameraList()
	if err != nil {
		return "", p.fail("camera-list-" + shimReason(err))
	}
	p.say("stage=shim ok cameras=%d", len(ids))

	p.stage = "resolve"
	arg := p.opt.camera
	// The shim's IDs are the Wyze "mac" field, whose shape is not
	// assumed (Gwell models may not use 12 hex digits). The shim itself
	// matches them case-insensitively (shim.go findGwellCameraByMAC).
	for _, id := range ids {
		if strings.EqualFold(id, arg) {
			p.say("stage=resolve ok by=mac")
			return id, nil
		}
	}
	norm := normalizeName(arg)
	var matches []string
	for _, id := range ids {
		info, err := shim.deviceInfo(id)
		if err != nil {
			return "", p.fail("device-info-" + shimReason(err))
		}
		if info.StreamName != "" && (info.StreamName == arg || info.StreamName == norm) {
			matches = append(matches, id)
		}
	}
	switch len(matches) {
	case 1:
		p.say("stage=resolve ok by=name")
		return matches[0], nil
	case 0:
		return "", p.fail("no-exact-match-in-shim-list")
	default:
		return "", p.fail(fmt.Sprintf("ambiguous-name matches=%d", len(matches)))
	}
}

func (p *probe) fetchToken(mac string) error {
	p.stage = "token"
	shim := newShimClient(p.opt.shimURL, p.deadline)
	cred, err := shim.cameraToken(mac)
	if err != nil {
		return p.fail("camera-token-" + shimReason(err))
	}
	tok, err := gwell.ParseAccessToken(cred.AccessID, cred.AccessToken)
	if err != nil {
		return p.fail("token-parse")
	}
	p.token = tok
	p.say("stage=token ok")
	return nil
}

// ---------------------------------------------------------------------
// connect / certify / initInfo (duplicated from gwell/session.go)
// ---------------------------------------------------------------------

func (p *probe) remaining() bool { return time.Now().Before(p.deadline) }

// connect mirrors Session.connect's discovery branch (session.go:301-326):
// list servers, then DetectReq each until one answers.
func (p *probe) connect() error {
	p.stage = "server"
	ch := make(chan []gwell.P2PServer, 1)
	go func() { ch <- gwell.DiscoverServersOrFallback() }()
	var servers []gwell.P2PServer
	select {
	case servers = <-ch:
	case <-time.After(time.Until(p.deadline)):
		return p.fail("discovery-timeout")
	}
	tried := 0
	for _, srv := range servers {
		if !p.remaining() {
			break
		}
		tried++
		c, err := net.DialTimeout("udp", srv.Addr(), 2*time.Second)
		if err != nil {
			continue
		}
		req := gwell.BuildDetectReq2()
		gwell.EncryptFrameFull(req, p.pwdKey)
		_ = c.SetWriteDeadline(clampDeadline(p.deadline, 2*time.Second))
		if _, err := c.Write(req); err != nil {
			c.Close()
			continue
		}
		_ = c.SetReadDeadline(clampDeadline(p.deadline, 2*time.Second))
		buf := make([]byte, 2048)
		n, err := c.Read(buf)
		if err == nil && n >= gwell.FrameHeaderSize {
			p.conn = c
			p.say("stage=server ok candidates=%d tried=%d", len(servers), tried)
			return nil
		}
		c.Close()
	}
	return p.fail(fmt.Sprintf("no-server-answered candidates=%d tried=%d", len(servers), tried))
}

func (p *probe) nextSqnum() uint32 {
	v := p.sqnum
	p.sqnum++
	return v
}

func (p *probe) write(b []byte) error {
	_ = p.conn.SetWriteDeadline(clampDeadline(p.deadline, 2*time.Second))
	_, err := p.conn.Write(b)
	return err
}

// read returns one datagram or an error at the step/overall deadline.
func (p *probe) read(buf []byte, step time.Duration) (int, error) {
	if !p.remaining() {
		return 0, errors.New("deadline")
	}
	_ = p.conn.SetReadDeadline(clampDeadline(p.deadline, step))
	return p.conn.Read(buf)
}

// certify sends ONE CertifyReq (no raw-form resend, unlike the proxy)
// and parses the reply as Session.certify does (session.go:361-394).
func (p *probe) certify() error {
	p.stage = "certify"
	req, randomKey := gwell.BuildCertifyReq(p.token, p.nextSqnum())
	if err := p.write(req); err != nil {
		return p.fail("send")
	}
	p.say("stage=certify sent size=%d", len(req))
	buf := make([]byte, 4096)
	stepEnd := clampDeadline(p.deadline, 6*time.Second)
	for time.Now().Before(stepEnd) {
		n, err := p.read(buf, time.Until(stepEnd))
		if err != nil {
			break
		}
		if n < gwell.FrameHeaderSize {
			continue
		}
		resp := append([]byte(nil), buf[:n]...)
		if gwell.DecryptFrameFull(resp, p.pwdKey) &&
			(resp[1] == gwell.SubTypeSessionInit || resp[1] == gwell.SubTypeSessionResp) {
			if res, perr := gwell.ParseCertifyResp(append([]byte(nil), buf[:n]...), randomKey, p.pwdKey); perr == nil {
				p.cert = res
				p.say("stage=certify ok size=%d sub=0x%02x", n, resp[1])
				return nil
			}
		}
		// Fallback parse (session.go:378-394).
		copy(resp, buf[:n])
		gwell.DecryptID(resp, p.pwdKey)
		gwell.DecryptFrame(resp)
		if (resp[1] == gwell.SubTypeSessionInit || resp[1] == gwell.SubTypeSessionResp) && n >= 36 {
			if u16(resp[26:28]) == 0 && u64(resp[28:36]) != 0 {
				p.cert = &gwell.CertifyResult{
					SessionID:  u64(resp[28:36]),
					SessionKey: gwell.NewRC5Key(randomKey[:]),
					RandomKey:  randomKey,
				}
				p.say("stage=certify ok size=%d sub=0x%02x parse=fallback", n, resp[1])
				return nil
			}
			p.say("certify recv size=%d sub=0x%02x code=%d", n, resp[1], u16(resp[26:28]))
		}
	}
	return p.fail("no-valid-certify-resp")
}

// initInfo sends ONE InitInfoMsg and collects the routing session ID
// (from 0x0D) and the device list (0xA7) as Session.initInfo does
// (session.go:405-451), then requires an EXACT device name match.
func (p *probe) initInfo(mac string) error {
	p.stage = "initinfo"
	msg := gwell.BuildInitInfoMsg(p.token, p.cert.SessionID, p.nextSqnum(), p.cert.SessionKey, p.pwdKey)
	if err := p.write(msg); err != nil {
		return p.fail("send")
	}
	p.say("stage=initinfo sent size=%d sub=0x%02x", len(msg), gwell.SubTypeInitInfoMsg)
	var devices []gwell.DeviceInfo
	buf := make([]byte, 4096)
	stepEnd := clampDeadline(p.deadline, 10*time.Second)
	for time.Now().Before(stepEnd) && (p.routingID == 0 || len(devices) == 0) {
		n, err := p.read(buf, time.Until(stepEnd))
		if err != nil {
			break
		}
		dec, _ := gwell.TryDecrypt(buf, n, p.cert.SessionKey, p.pwdKey)
		if dec == nil {
			continue
		}
		p.say("initinfo recv size=%d proto=0x%02x sub=0x%02x %s", n, dec[0], dec[1], describeFlags(u32(dec[20:24])))
		if dec[1] == gwell.SubTypeSessionResp && n >= 36 && p.routingID == 0 {
			p.routingID = u64(dec[28:36])
		}
		if dec[1] == 0xA7 && n > hdrLen {
			if devs := gwell.ParseInitInfoResp(dec[hdrLen:n]); len(devs) > 0 {
				devices = devs
				// The certify reply's id is the fallback routing id, so
				// wait only briefly for a later 0x0D once the list is in.
				if p.routingID == 0 {
					stepEnd = clampDeadline(stepEnd, time.Second)
				}
			}
		}
	}
	// Native takes the routing id from the certify reply itself
	// ([28:36] when [26:28]==0, iv_gutes_on_respfrm_certify_resp:20-22),
	// which is p.cert.SessionID. Use it when no later 0x0D arrived;
	// when both exist report only whether they agree, never the value.
	routingFrom := "0x0d"
	if p.routingID == 0 {
		p.routingID = p.cert.SessionID
		routingFrom = "certify"
	} else {
		p.say("initinfo routing_eq_certify=%t", p.routingID == p.cert.SessionID)
	}
	if p.routingID == 0 {
		return p.fail(fmt.Sprintf("no-routing-id devices=%d", len(devices)))
	}
	if len(devices) == 0 {
		return p.fail("no-device-list")
	}
	var match []gwell.DeviceInfo
	for _, d := range devices {
		if d.Name == mac {
			match = append(match, d)
		}
	}
	if len(match) != 1 {
		return p.fail(fmt.Sprintf("device-not-exactly-matched devices=%d exact=%d", len(devices), len(match)))
	}
	p.devTID = match[0].TID
	p.say("stage=initinfo ok routing=set routing_from=%s devices=%d exact_match=1", routingFrom, len(devices))
	return nil
}

// ---------------------------------------------------------------------
// 0xB7 -> 0xB8
// ---------------------------------------------------------------------

func randKey16() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	return binary.LittleEndian.Uint16(b[:])
}

// readModel sends exactly one 0xB7 and waits for the matching 0xB8.
// This is the ONLY call site that sends a 0xB7; there is no resend. It
// refuses a second call unless a 0xAE has gone out (write mode's
// re-read), and any third call.
func (p *probe) readModel() error {
	p.stage = "b7"
	maxReads := 1
	if p.opt.write && p.sentAE {
		maxReads = 2
	}
	if p.readsSent >= maxReads {
		return p.fail("refusing-extra-b7")
	}
	p.readSqnum = p.nextSqnum()
	req, err := buildGDMReadReq(p.routingID, p.readSqnum, p.devTID, p.opt.leaf, p.cert.SessionKey, p.pwdKey)
	if err != nil {
		return p.fail("build")
	}
	p.readsSent++
	p.b7Acked, p.readDone = false, false
	if err := p.write(req); err != nil {
		return p.fail("send")
	}
	p.say("%sstage=b7 sent size=%d proto=0x%02x sub=0x%02x %s leaf=%q",
		p.prefix, len(req), req[0], req[1], describeFlags(u32(req[20:24])), p.opt.leaf)

	p.stage = "b7-ack"
	if err := p.pump(p.deadline, func() bool { return p.readDone }); err != nil {
		return err
	}
	if p.readDone {
		return nil
	}
	if p.b7Acked {
		return p.fail("timeout-waiting-for-0xb8")
	}
	return p.fail("timeout-waiting-for-0xb7-ack")
}

// pump reads and dispatches datagrams until done() or stepEnd (itself
// clamped to the overall deadline by read).
func (p *probe) pump(stepEnd time.Time, done func() bool) error {
	buf := make([]byte, 4096)
	for p.remaining() && time.Now().Before(stepEnd) && !done() {
		n, err := p.read(buf, time.Until(stepEnd))
		if err != nil {
			break
		}
		d := append([]byte(nil), buf[:n]...)
		if _, err := p.handleDatagram(d); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// Guarded write: 0xB7, precondition, ONE 0xAE -> 0xAF, 0xB7
// ---------------------------------------------------------------------

func stageReason(err error) string {
	var se *stageError
	if errors.As(err, &se) {
		return se.stage + ":" + se.reason
	}
	return "internal"
}

// writeFlow runs only when parseArgs set opt.write.
func (p *probe) writeFlow() error {
	if !p.opt.write {
		return p.fail("not-write-mode")
	}
	if err := p.readModel(); err != nil {
		return &stageError{"precondition", "precondition-failed read=" + stageReason(err)}
	}
	nv := p.lastNV
	if !nv.NVMIsInt || nv.NVM != p.opt.ifCurrent {
		return &stageError{"precondition", fmt.Sprintf("precondition-failed current=%s want=%d", nv.NightViewMode, p.opt.ifCurrent)}
	}
	p.stage = "precondition"
	p.say("stage=precondition ok current=%d", nv.NVM)

	writeErr := p.writeNightView()
	if !p.sentAE {
		return writeErr
	}
	// Re-read whatever happened to the write, so the state is known.
	p.prefix = "after: "
	readErr := p.readModel()
	if writeErr != nil {
		return writeErr
	}
	if readErr != nil {
		return readErr
	}
	if !p.lastNV.NVMIsInt || p.lastNV.NVM != p.opt.setNV {
		p.stage = "verify"
		return p.fail(fmt.Sprintf("reread=%s want=%d", p.lastNV.NightViewMode, p.opt.setNV))
	}
	p.stage = "done"
	p.say("stage=done write ok")
	return nil
}

// writeNightView sends the ONE 0xAE (no resend, no retry) and waits for
// its ACK and the 0xAF reply. It is the only caller of the 0xAE builder.
func (p *probe) writeNightView() error {
	p.stage = "ae"
	if !p.opt.write || p.sentAE || p.token == nil || p.cert == nil {
		return p.fail("refusing-0xae")
	}
	// Native adds the dst block only for a nonzero dst
	// (giot_eif_send_data_object_mesg@001a3f90.c:92-96); this builder
	// always sets it, so a zero id would mean an unknown destination.
	// Report only that the check failed, never the values.
	if p.devTID == 0 || p.routingID == 0 || p.token.AccessID == 0 {
		return p.fail("refusing-0xae-bad-ids")
	}
	// Send nothing that cannot be confirmed: the ACK/0xAF wait and the
	// re-read must both fit in what is left of --timeout.
	if time.Until(p.deadline) < minWriteBudget {
		p.stage = "precondition"
		return p.fail("insufficient-budget")
	}
	p.aeSqnum = p.nextSqnum()
	p.aeMsgID = newMsgID()
	// term_id [24:32] is the token's access id: native writes its own
	// term id (+0x2e0) there, the same field it sends in CertifyReq
	// [4:12], which the Go handshake fills from AccessID.
	req, err := buildNightViewWriteReq(p.routingID, p.aeSqnum, p.token.AccessID, p.aeMsgID, p.devTID, p.opt.setNV, p.cert.SessionKey, p.pwdKey)
	if err != nil {
		return p.fail("build")
	}
	p.sentAE = true // set before the write: a failed send is not retried
	if err := p.write(req); err != nil {
		return p.fail("send")
	}
	p.say("stage=ae sent size=%d proto=0x%02x sub=0x%02x %s path=nightViewMode value=%d",
		len(req), req[0], req[1], describeFlags(u32(req[20:24])), p.opt.setNV)

	p.stage = "ae-ack"
	if err := p.pump(clampDeadline(p.deadline, aeReplyWait), func() bool { return p.afDone }); err != nil {
		return err
	}
	if !p.afDone {
		if p.aeAcked {
			return p.fail("timeout-waiting-for-0xaf")
		}
		return p.fail("timeout-waiting-for-0xae-ack")
	}
	p.stage = "af"
	if !writeErrOK(p.afResp.Err) {
		return p.fail(fmt.Sprintf("err-code=%d", p.afResp.Err))
	}
	// The app's success signal is keyed on the msg_id echo: native passes
	// [48:52] (frame+0x30 = param_3+0x1e0) to the callback
	// (send_data_object_mesg_resp:175-177) and Java finds the emitter by
	// that id (MessageMgr.java:306-313). writeFlow still re-reads.
	if p.afResp.MsgID != p.aeMsgID {
		return p.fail("msg-id-mismatch")
	}
	return nil
}

// handleDatagram dispatches on byte [0] (spec 0, 7.11). It returns
// done=true once the matching 0xB8 has been reported.
func (p *probe) handleDatagram(d []byte) (bool, error) {
	if len(d) < 4 {
		p.say("recv size=%d drop=short", len(d))
		return false, nil
	}
	if int(u16(d[2:4])) >= maxDatagram {
		p.say("recv size=%d proto=0x%02x drop=oversize", len(d), d[0])
		return false, nil
	}
	switch d[0] {
	case protoFrag:
		return p.handleFragment(d)
	case protoRouted:
		if int(u16(d[2:4])) != len(d) {
			p.say("recv size=%d proto=0x7e drop=length-mismatch", len(d))
			return false, nil
		}
		return p.handleFrame(d, "datagram")
	case protoPlain:
		p.say("recv size=%d proto=0x7f sub=0x%02x ignored", len(d), d[1])
	case protoMTP:
		p.say("recv size=%d proto=0xc0 ignored", len(d))
	default:
		p.say("recv size=%d proto=0x%02x ignored", len(d), d[0])
	}
	return false, nil
}

func (p *probe) handleFragment(d []byte) (bool, error) {
	if d[1] == fragTypeAck {
		p.say("frag-ack recv size=%d ignored", len(d))
		return false, nil
	}
	h, payload, err := decodeFragment(d)
	if err != nil {
		p.say("frag recv size=%d drop=%s", len(d), err.Error())
		return false, nil
	}
	// ACK every valid fragment, duplicates included, before reassembly
	// (spec 2).
	ack := buildFragAck(h, randKey16())
	ackState := "sent"
	if err := p.write(ack); err != nil {
		ackState = "send-failed"
	}
	frame, status := p.reassembler.add(h, payload, time.Now())
	p.say("frag recv size=%d idx=%d count=%d orig_len=%d opt_lan=%t ack=%s(%d) state=%s",
		len(d), h.Index, h.Count, h.OrigLen, h.OptLAN, ackState, len(ack), status)
	if frame == nil {
		return false, nil
	}
	if frame[0] != protoRouted || int(u16(frame[2:4])) != len(frame) {
		p.say("reassembled size=%d proto=0x%02x drop=bad-inner-header", len(frame), frame[0])
		return false, nil
	}
	return p.handleFrame(frame, "reassembled")
}

// handleFrame processes one whole (encrypted) 0x7E GUTES frame.
func (p *probe) handleFrame(raw []byte, via string) (bool, error) {
	if len(raw) < hdrLen {
		p.say("frame size=%d via=%s drop=short", len(raw), via)
		return false, nil
	}
	flags := u32(raw[20:24]) // never encrypted
	if encMode(flags) != encModeMode {
		p.say("frame size=%d via=%s sub=0x%02x %s drop=not-mode-2", len(raw), via, raw[1], describeFlags(flags))
		return false, nil
	}
	f := append([]byte(nil), raw...)
	chkOK := gwell.DecryptFrameMode2(f, p.cert.SessionKey, p.pwdKey)
	sub := f[1]
	// Routing filter (spec 6.3); also the wrong-key detector for
	// bit-21 frames, whose "true" from DecryptFrameMode2 means nothing.
	// The chkval covers the decrypted [4:12] (DecryptID runs before
	// VerifyChkval, as native rc5_decrypt:27, 54-55), so for a non-bit-21
	// frame chk=ok with an id mismatch means the server used another id,
	// and chk=bad means a wrong key or decryption. For bit-21 frames the
	// chkval is not checked (chk=n/a). Only booleans are printed.
	if id := u64(f[4:12]); id != p.routingID {
		chk := "n/a"
		if flags&flagResp == 0 {
			chk = "bad"
			if chkOK {
				chk = "ok"
			}
		}
		p.say("frame size=%d via=%s sub=0x%02x %s drop=routing-filter chk=%s resp=%d id_eq_certify=%t",
			len(raw), via, sub, describeFlags(flags), chk, (flags>>21)&1, id == p.cert.SessionID)
		return false, nil
	}
	if flags&flagResp == 0 && !chkOK {
		p.say("frame size=%d via=%s sub=0x%02x %s drop=chkval", len(raw), via, sub, describeFlags(flags))
		return false, nil
	}
	ownSq := u32(f[12:16])

	// Incoming ACK for one of our frames.
	if flags&flagAck != 0 {
		if sub == subGDMRead && ownSq == p.readSqnum && len(f) >= 28 {
			code := u16(f[26:28])
			p.say("stage=b7-ack recv size=%d via=%s sub=0x%02x %s code=%d", len(raw), via, sub, describeFlags(flags), code)
			if code != 0 {
				return false, p.fail(fmt.Sprintf("ack-code=%d(%s)", code, ackCodeName(code)))
			}
			if !p.b7Acked {
				p.b7Acked = true
				p.stage = "b8"
			}
			return false, nil
		}
		// ACK for our one 0xAE, matched like the 0xB7 one on its own
		// sqnum [12:16] (iv_gutes_on_rcvfrm_ack).
		if sub == subGDMWrite && p.sentAE && ownSq == p.aeSqnum && len(f) >= 28 {
			code := u16(f[26:28])
			p.say("stage=ae-ack recv size=%d via=%s sub=0x%02x %s code=%d", len(raw), via, sub, describeFlags(flags), code)
			if code != 0 {
				return false, p.fail(fmt.Sprintf("ack-code=%d(%s)", code, ackCodeName(code)))
			}
			if !p.aeAcked {
				p.aeAcked = true
				p.stage = "af"
			}
			return false, nil
		}
		p.say("ack recv size=%d via=%s sub=0x%02x %s ignored", len(raw), via, sub, describeFlags(flags))
		return false, nil
	}

	// ACK before matching, duplicates included (spec 3.1, 7.6), but only
	// for 0xB8, and for 0xAF once our 0xAE went out: an ACK carries the
	// received sub-type in byte [1], and the probe must never put
	// 0xAE/0xAC/0xB0/0xA4 (or anything else) on the wire as an ACK.
	// Other ACK-required pushes are withheld; if one turns out to need an
	// ACK, add it here explicitly.
	if ackRequired(flags) && !p.ackAllowed(sub) {
		p.say("frame size=%d via=%s sub=0x%02x %s ack-withheld", len(raw), via, sub, describeFlags(flags))
	} else if ackRequired(flags) {
		ack := buildBitAck(sub, p.routingID, ownSq, 0, p.cert.SessionKey, p.pwdKey)
		state := "sent"
		if err := p.write(ack); err != nil {
			state = "send-failed"
		}
		p.say("ack %s size=%d sub=0x%02x for_flags=0x%08x", state, len(ack), sub, flags)
	}

	if sub == subGDMWriteResp && flags&flagResp != 0 && p.sentAE {
		return p.handleWriteResp(f, len(raw), via, flags)
	}
	if sub != subGDMResp || flags&flagResp == 0 {
		p.say("frame recv size=%d via=%s sub=0x%02x %s ignored", len(raw), via, sub, describeFlags(flags))
		return false, nil
	}
	// Match on the echoed request sqnum [16:20], not [12:16] (spec 7.5).
	if u32(f[16:20]) != p.readSqnum {
		p.say("frame recv size=%d via=%s sub=0xb8 %s unmatched-sqnum ignored", len(raw), via, describeFlags(flags))
		return false, nil
	}
	if p.readDone {
		p.say("frame recv size=%d via=%s sub=0xb8 %s duplicate ignored", len(raw), via, describeFlags(flags))
		return false, nil
	}
	p.stage = "b8"
	zipped := flags&flagZip != 0
	uf, err := unzipFrame(f)
	if err != nil {
		return false, p.fail(err.Error())
	}
	resp, err := parseGDMResp(uf)
	if err != nil {
		return false, p.fail(err.Error())
	}
	p.say("stage=b8 recv size=%d via=%s sub=0x%02x %s zipped=%t unzipped_len=%d err=%d json=%t json_len=%d",
		len(raw), via, sub, describeFlags(flags), zipped, len(uf), resp.Err, resp.HasJSON, len(resp.JSON))
	if resp.Err != 0 {
		return false, p.fail(fmt.Sprintf("reply-err=0x%04x", resp.Err))
	}
	root, err := decodeJSON(resp.JSON)
	if err != nil {
		return false, p.fail(err.Error())
	}
	if p.opt.keys {
		for _, l := range keyLines(root) {
			p.say("%s", l)
		}
	}
	nv := extractNV(root)
	p.lastNV = nv
	p.readDone = true
	p.say("%snightViewMode=%s pan=%s fixed=%s", p.prefix, nv.NightViewMode, nv.Pan, nv.Fixed)
	p.say("%snightVisionCon=%s", p.prefix, nv.NightVisionCon)
	p.say("%siRLight=%s", p.prefix, nv.IRLight)
	if p.opt.write {
		p.say("%sstage=read ok", p.prefix)
		return true, nil
	}
	p.stage = "done"
	p.say("stage=done read ok")
	return true, nil
}

// ackAllowed is the ACK allowlist: exactly 0xB8, and 0xAF only after
// this run sent its 0xAE.
func (p *probe) ackAllowed(sub byte) bool {
	return sub == subGDMResp || (sub == subGDMWriteResp && p.sentAE)
}

// handleWriteResp reports the 0xAF for our 0xAE. Native dispatches a
// reply to its pending request by [16:20] == request sqnum and
// sub == request sub + 1 (iv_gutes_on_rcvfrm_resp:15-16), so that is
// the match here. The msg_id echo [48:52] is what the app's success
// callback is keyed on (send_data_object_mesg_resp:92, 175-177), so
// writeNightView requires it to equal our 0xAE's msg_id.
func (p *probe) handleWriteResp(f []byte, size int, via string, flags uint32) (bool, error) {
	if u32(f[16:20]) != p.aeSqnum {
		p.say("frame recv size=%d via=%s sub=0xaf %s unmatched-sqnum ignored", size, via, describeFlags(flags))
		return false, nil
	}
	if p.afDone {
		p.say("frame recv size=%d via=%s sub=0xaf %s duplicate ignored", size, via, describeFlags(flags))
		return false, nil
	}
	uf, err := unzipFrame(f)
	if err != nil {
		return false, p.fail(err.Error())
	}
	r, err := parseWriteResp(uf)
	if err != nil {
		return false, p.fail(err.Error())
	}
	p.afResp, p.afDone = r, true
	b54 := "absent"
	if r.HasB54 {
		b54 = fmt.Sprint(r.B54)
	}
	p.say("stage=af recv size=%d via=%s sub=0x%02x %s err_code=%d success=%t msg_id_eq=%t b54=%s",
		size, via, f[1], describeFlags(flags), r.Err, writeErrOK(r.Err), r.MsgID == p.aeMsgID, b54)
	return true, nil
}

// ackCodeName names the incoming ACK codes from on_rcvfrm_ack (spec 3.4).
func ackCodeName(c uint16) string {
	switch c {
	case 1:
		return "NEED_CERTIFY"
	case 4:
		return "SIGNATURE_ERR"
	case 5:
		return "DEVICE_DISABLED"
	case 0xb:
		return "ACTIVECODE_ERR"
	case 0xc:
		return "NOT_FIND_TERM"
	}
	return "error"
}
