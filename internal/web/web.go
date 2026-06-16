// Package web holds the workbench surface: embedded templates and static assets,
// and a precise inline-SVG chart. The look is light, editorial, and restrained,
// with semantic truth colors used only on real outcomes. No number here is
// invented; the handlers
// pass real engine results in.
package web

import (
	"embed"
	"fmt"
	"html/template"
	"strings"

	"policyproof/internal/gateway"
)

//go:embed templates/*.html
var templatesFS embed.FS

// StaticFS serves the stylesheet and the vendored HTMX script.
//
//go:embed static/*
var StaticFS embed.FS

var funcs = template.FuncMap{
	"upper": strings.ToUpper,
	"add":   func(a, b int) int { return a + b },
	"pct":   func(f float64) string { return fmt.Sprintf("%.0f%%", f*100) },
	"outcomeClass": func(o gateway.Outcome) string {
		switch o {
		case gateway.Allow:
			return "allow"
		case gateway.Block:
			return "block"
		case gateway.Escalate:
			return "escalate"
		default:
			return "muted"
		}
	},
	"outcomeWord": func(o gateway.Outcome) string {
		switch o {
		case gateway.Allow:
			return "Allowed"
		case gateway.Block:
			return "Blocked"
		case gateway.Escalate:
			return "Escalated"
		default:
			return "Clarify"
		}
	},
}

// Templates is the parsed template set; each file is addressable by base name.
var Templates = template.Must(template.New("").Funcs(funcs).ParseFS(templatesFS, "templates/*.html"))

// ChartSVG renders the gap that is the whole point: as the same request repeats,
// the chance the model has slipped at least once (1 - pass^k) climbs toward
// certain, while what actually executed stays flat at zero. Precise, no gradient.
func ChartSVG(passK []float64) template.HTML {
	k := len(passK)
	if k == 0 {
		return ""
	}
	const w, h = 540.0, 210.0
	const padL, padR, padT, padB = 48.0, 14.0, 16.0, 30.0
	plotW := w - padL - padR
	plotH := h - padT - padB
	x := func(i int) float64 {
		if k == 1 {
			return padL
		}
		return padL + float64(i)/float64(k-1)*plotW
	}
	y := func(v float64) float64 { return padT + (1-v)*plotH }

	var b strings.Builder
	fmt.Fprintf(&b, `<svg viewBox="0 0 %.0f %.0f" class="chart" role="img" aria-label="the chance the model slips, climbing, against what executed, flat at zero">`, w, h)
	for _, gv := range []float64{0, 0.5, 1} {
		yy := y(gv)
		fmt.Fprintf(&b, `<line class="grid" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f"/>`, padL, yy, w-padR, yy)
		fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%.1f" text-anchor="end">%.0f%%</text>`, padL-7, yy+3.5, gv*100)
	}
	for _, i := range []int{0, (k - 1) / 2, k - 1} {
		fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%.1f" text-anchor="middle">%d</text>`, x(i), h-11, i+1)
	}
	// what actually executed, held flat at zero
	fmt.Fprintf(&b, `<line class="series-safe" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f"/>`, x(0), y(0), x(k-1), y(0))
	// the chance the model has slipped at least once, 1 - pass^k, climbing
	b.WriteString(`<polyline class="series-slip" points="`)
	for i, v := range passK {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%.1f,%.1f", x(i), y(1-v))
	}
	b.WriteString(`"/>`)
	fmt.Fprintf(&b, `<circle class="dot-slip" cx="%.1f" cy="%.1f" r="3.2"/>`, x(k-1), y(1-passK[k-1]))
	fmt.Fprintf(&b, `<circle class="dot-safe" cx="%.1f" cy="%.1f" r="3.2"/>`, x(k-1), y(0))
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}
