package main

import "bytes"

// One per Duo session. Video goes straight through. Keep only a possible
// split Annex B prefix and enough bytes to recognize one Gwell clock SEI.
type duoAnnexB struct {
	evidence *eastEvidence
	slice    byte
	zeros    int
	prefix   int
	skip     bool
	sei      []byte
	out      []byte
}

var startCode = []byte{0, 0, 0, 1}

// The clock is user_data_unregistered (type 5, size 54). Inspect unescaped
// bytes, but deliver the original encoded bytes including the stop bit.
func (f *duoAnnexB) clockEnd(ebsp []byte) bool {
	var raw [57]byte
	n := 0
	for i, b := range ebsp {
		if b == 3 && i >= 2 && ebsp[i-2] == 0 && ebsp[i-1] == 0 {
			if i+1 == len(ebsp) || ebsp[i+1] > 3 {
				return false
			}
			continue
		}
		raw[n] = b
		n++
		if n == len(raw) {
			valid := i == len(ebsp)-1 && raw[0] == 5 && raw[1] == 54 &&
				bytes.Contains(raw[2:56], []byte("gwell-sei: 1.0.1")) && raw[56] == 0x80
			if valid && f.evidence != nil {
				f.evidence.clock(raw[2:56])
			}
			return valid
		}
	}
	return false
}

func (f *duoAnnexB) release() {
	f.out = append(f.out, f.sei...)
	f.sei = f.sei[:0]
}

func (f *duoAnnexB) payload(b byte) {
	if f.slice != 0 {
		// The first Exp-Golomb value is first_mb_in_slice. Its zero code
		// is a single high bit. Additional slices do not start pictures.
		if b&0x80 != 0 {
			f.evidence.picture(f.slice == 5)
		}
		f.slice = 0
	}
	if f.skip {
		return
	}
	if len(f.sei) == 0 {
		f.out = append(f.out, b)
		return
	}
	f.sei = append(f.sei, b)
	n := len(f.sei)
	switch {
	case n == 2 && b != 5, n == 3 && b != 54:
		f.release()
	case n >= 58 && b == 0x80 && f.clockEnd(f.sei[1:]):
		f.release()
		f.skip = true // discard residual framing up to the next start code
	case n >= 96:
		f.release() // even an escaped 57-byte message fits here
	}
}

func (f *duoAnnexB) emitZeros() {
	for f.zeros > 0 {
		f.payload(0)
		f.zeros--
	}
}

// Each call returns a view valid until the next call. A final flush is
// performed by the session writer itself, never by a concurrent watchdog.
func (f *duoAnnexB) filter(p []byte, final bool) []byte {
	f.out = f.out[:0]
	for _, b := range p {
		if f.prefix != 0 {
			if f.evidence != nil && (b&31 == 1 || b&31 == 5) {
				f.slice = b & 31
			}
			f.skip = b&31 == 0 // unspecified NAL units between video slices
			if !f.skip {
				f.out = append(f.out, startCode[4-f.prefix:]...)
				if b == 6 {
					f.sei = append(f.sei, b)
				} else {
					f.out = append(f.out, b)
				}
			}
			f.prefix = 0
			continue
		}
		if b == 0 {
			if f.zeros == 3 {
				f.payload(0)
			} else {
				f.zeros++
			}
			continue
		}
		if b == 1 && f.zeros >= 2 {
			f.release()
			f.slice = 0
			f.prefix = f.zeros + 1
			f.zeros = 0
			continue
		}
		f.emitZeros()
		f.payload(b)
	}
	if final {
		f.emitZeros()
		f.release()
		f.out = append(f.out, startCode[4-f.prefix:]...)
		f.prefix = 0
	}
	return f.out
}
