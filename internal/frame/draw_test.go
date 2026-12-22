package frame

import (
	"image"
	"image/color"
	"image/png"
	"os"
	"testing"
)

// The buttons are drawn at every scale, react to the mouse, and the rest of
// the bar has the header's own colour.
func TestTitleBarButtons(t *testing.T) {
	const minB, closeB = 8, 20
	for _, scale := range []float64{1, 1.25, 1.5, 2, 3} {
		w, h, bw := int(300*scale), int(36*scale), int(46*scale+.5)
		at := func(b []byte, x, y int) color.RGBA { i := (y*w + x) * 4; return color.RGBA{b[i+2], b[i+1], b[i], 255} }
		calm := drawBar(w, h, scale, true, 0, 0, minB, closeB)
		hot := drawBar(w, h, scale, true, closeB, 0, minB, closeB)
		held := drawBar(w, h, scale, true, closeB, closeB, minB, closeB)
		bar := color.RGBA{0x40, 0x3d, 0x39, 255} // the app's gray, DESIGN.md
		corner := w - 2
		if at(calm, 5, 5) != bar || at(calm, corner, 2) != bar || at(hot, corner, 2) != (color.RGBA{0xb5, 0x09, 0x09, 255}) || at(held, corner, 2) == at(hot, corner, 2) || at(hot, w-bw-3, 2) != bar {
			t.Errorf("%v: colours", scale)
		}
		for i, name := range []string{"close", "minimise"} {
			if c := at(calm, w-(i+1)*bw+bw/2, h/2); c.R < 0xc0 {
				t.Errorf("%v: %s has no sign: %v", scale, name, c)
			}
		}
		if f := os.Getenv("FRAME_PNG"); f != "" && scale == 3 {
			im := image.NewRGBA(image.Rect(0, 0, w, 3*h))
			for n, b := range [][]byte{calm, hot, drawBar(w, h, scale, true, minB, 0, minB, closeB)} {
				for y := 0; y < h; y++ {
					for x := 0; x < w; x++ {
						im.Set(x, n*h+y, at(b, x, y))
					}
				}
			}
			o, _ := os.Create(f)
			_ = png.Encode(o, im)
			_ = o.Close()
		}
	}
}
