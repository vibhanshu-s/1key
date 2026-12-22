package frame

import "math"

// Colours from DESIGN.md: the title bar goes on into the page below it.
type rgb struct{ r, g, b float64 }

var (
	bar      = rgb{0x40, 0x3d, 0x39} // gray
	barLine  = rgb{0x63, 0x5f, 0x58} // app-line
	barHot   = rgb{0x52, 0x4e, 0x49} // app-lift
	barHeld  = rgb{0x25, 0x24, 0x22} // dark
	redHot   = rgb{0xb5, 0x09, 0x09}
	redHeld  = rgb{0x8b, 0x0a, 0x03}
	ink      = rgb{0xcc, 0xc5, 0xb9} // stone
	inkLit   = rgb{0xff, 0xfc, 0xf2} // cream, on red
	inkQuiet = rgb{0x98, 0x91, 0x86} // app-edge, while another window is in use
)

func colorRef(c rgb) uint32 { return uint32(c.r) | uint32(c.g)<<8 | uint32(c.b)<<16 }

func mix(a, b rgb, t float64) rgb {
	return rgb{a.r + (b.r-a.r)*t, a.g + (b.g-a.g)*t, a.b + (b.b-a.b)*t}
}

const buttonWidth = 46 // at 100 %

type line struct{ x1, y1, x2, y2 float64 }

// drawBar draws the title bar: blue, green, red and an unused byte for each
// pixel, from the top. scale is 1 at 100 %.
func drawBar(w, h int, scale float64, active bool, hot, held, minButton, closeButton int) []byte {
	out := make([]byte, w*h*4)
	put := func(x, y int, c rgb) {
		i := (y*w + x) * 4
		out[i], out[i+1], out[i+2], out[i+3] = byte(c.b+.5), byte(c.g+.5), byte(c.r+.5), 255
	}
	bw := int(buttonWidth*scale + .5)
	for i, id := range []int{closeButton, minButton} {
		left, back, front := w-(i+1)*bw, bar, ink
		if !active {
			front = inkQuiet
		}
		lit, pressed := barHot, barHeld
		if id == closeButton {
			lit, pressed = redHot, redHeld
		}
		if hot == id {
			back, front = lit, ink
			if id == closeButton {
				front = inkLit
			}
			if held == id {
				back = pressed
			}
		}
		// The sign: 10 wide, in the middle, on whole pixels so that it is sharp.
		r := math.Round(5 * scale)
		cx, cy := float64(left)+math.Floor(float64(bw)/2), math.Floor(float64(h)/2)
		thick := math.Max(1, math.Round(1.2*scale))
		ls := []line{{cx - r, cy + .5, cx + r, cy + .5}}
		if thick >= 2 {
			ls[0].y1, ls[0].y2 = cy, cy
		}
		if id == closeButton {
			ls = []line{{cx - r, cy - r, cx + r, cy + r}, {cx - r, cy + r, cx + r, cy - r}}
		}
		for y := 0; y < h; y++ {
			for x := max(0, left); x < left+bw; x++ {
				cover := 0.
				for _, l := range ls {
					cover = math.Max(cover, thick/2+.5-l.distance(float64(x)+.5, float64(y)+.5))
				}
				put(x, y, mix(back, front, math.Min(1, math.Max(0, cover))))
			}
		}
	}
	for y := 0; y < h; y++ {
		for x := 0; x < w-2*bw; x++ {
			put(x, y, bar)
		}
	}
	return out
}

func (l line) distance(x, y float64) float64 {
	dx, dy := l.x2-l.x1, l.y2-l.y1
	t := math.Min(1, math.Max(0, ((x-l.x1)*dx+(y-l.y1)*dy)/(dx*dx+dy*dy)))
	return math.Hypot(x-l.x1-t*dx, y-l.y1-t*dy)
}
