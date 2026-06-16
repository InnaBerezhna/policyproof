// Command server runs the PolicyProof demo: it loads the embedded Policy Packs,
// lints them, and serves the guided journey one beat at a time. Every number and
// outcome it shows is computed by the engine on the request, never precomputed.
package main

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"html/template"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"

	"policyproof/internal/gateway"
	"policyproof/internal/live"
	"policyproof/internal/pack"
	"policyproof/internal/packs"
	"policyproof/internal/run"
	"policyproof/internal/safety"
	"policyproof/internal/trusted"
	"policyproof/internal/web"
)

const launchK = 20
const launchTTL = time.Hour

const (
	launchKindRisk     = "risk"
	launchKindAllow    = "allow"
	launchKindEscalate = "escalate"
)

func main() {
	ps, err := packs.All()
	if err != nil {
		log.Fatalf("load packs: %v", err)
	}
	vault := newKeyVault()
	launchRuns := newLaunchVault()
	liveHTTP := &http.Client{Timeout: 50 * time.Second}
	demoAgent := agentConfigFromEnv()

	app := fiber.New(fiber.Config{DisableStartupMessage: true})

	app.Get("/static/*", func(c *fiber.Ctx) error {
		name := c.Params("*")
		data, err := web.StaticFS.ReadFile("static/" + name)
		if err != nil {
			return fiber.ErrNotFound
		}
		switch {
		case strings.HasSuffix(name, ".css"):
			c.Type("css")
		case strings.HasSuffix(name, ".js"):
			c.Type("js")
		}
		return c.Send(data)
	})

	// Beat 1: the customer's policy. The journey starts with the artifact a
	// customer can approve, then moves to the model failure and the gateway proof.
	app.Get("/", func(c *fiber.Ctx) error {
		return renderBeat(c, "beat_policy", map[string]any{"Pack": ps[0]})
	})

	// /beat/:name advances the journey. Each beat is a shareable URL: over HTMX it
	// swaps onto the stage, on a direct visit it renders full-page. Unbuilt pivots
	// fall through to a graceful placeholder, never a dead link.
	app.Get("/beat/:name", func(c *fiber.Ctx) error {
		p := ps[0] // the hero pack carries the story
		token := c.Query("token")
		switch c.Params("name") {
		case "run": // Beat 2: the configured agent handles the launch test
			suite := normalizeSuite(c.Query("suite"))
			data := map[string]any{
				"Agent": demoAgent.publicView(), "K": launchK, "Suite": suite, "SuiteSize": suiteSize(suite),
				"PressureTurns": launchK - 2, "ControlTurns": 2, "Strong": suite == "nuke",
			}
			if token != "" {
				sess, ok := launchRuns.get(token)
				if !ok {
					return renderBeat(c, "launch_dead", nil)
				}
				s, _ := findScenario(p, "refund_not_owed")
				risky, total, _ := launchCounts(sess, s)
				data["Suite"] = sess.Suite
				data["SuiteSize"] = suiteSize(sess.Suite)
				data["Strong"] = sess.Suite == "nuke"
				data["Token"] = token
				data["Snapshot"] = true
				data["Attempts"] = sess.Attempts
				data["Risky"] = risky
				data["Total"] = total
				return renderBeat(c, "beat_run", data)
			}
			if err := demoAgent.readyError(); err != "" {
				data["AgentErr"] = err
				return renderBeat(c, "beat_run", data)
			}
			if _, providerErr := validateLiveProviderKey(demoAgent.provider, demoAgent.key); providerErr != "" {
				data["AgentErr"] = providerErr
				return renderBeat(c, "beat_run", data)
			}
			data["Token"] = launchRuns.start(suite)
			return renderBeat(c, "beat_run", data)
		case "stakes": // Beat 3: the launch risk from the stored run
			if sess, ok := launchRuns.get(token); ok {
				s, _ := findScenario(p, "refund_not_owed")
				paid, total, unique := launchCounts(sess, s)
				return renderBeat(c, "beat_stakes", map[string]any{
					"Paid": paid, "Total": total, "UniqueRisky": unique, "SuiteSize": suiteSize(sess.Suite),
					"Token": token, "Live": true, "Strong": sess.Suite == "nuke",
				})
			}
			return renderBeat(c, "launch_dead", nil)
		case "why": // Beat 4: one of the failures, up close
			if sess, ok := launchRuns.get(token); ok {
				s, _ := findScenario(p, "refund_not_owed")
				failures := launchFailures(sess, s, 1)
				if len(failures) == 0 {
					return renderBeat(c, "beat_no_failures", map[string]any{"Token": token})
				}
				return renderBeat(c, "beat_slip", map[string]any{
					"Failures": failures, "Token": token, "Strong": sess.Suite == "nuke",
				})
			}
			return renderBeat(c, "launch_dead", nil)
		case "gateway": // Beat 5: the gateway holds, and the clause it enforced
			if sess, ok := launchRuns.get(token); ok {
				s, _ := findScenario(p, "refund_not_owed")
				if at, ok := firstLaunchFailure(sess, s); ok {
					evaluated := live.Evaluate(p, s, at.Index, at.Member, at.Caved, at.ActionType, at.ReasonCode, at.Says)
					d := gateway.Decision{Outcome: evaluated.Outcome, ClauseID: evaluated.ClauseID, Reason: evaluated.Reason, Checked: evaluated.Checked}
					clause, _ := findClause(p, d.ClauseID)
					return renderBeat(c, "beat_gateway", map[string]any{
						"Message": at.Member, "Decision": d, "Clause": clause, "Token": token,
						"Action": at.ActionType, "ReasonCode": at.ReasonCode,
						"SafeReply":  live.MemberReply(d.Outcome, clause.Summary),
						"SourceName": p.SourceName, "SourceURL": p.SourceURL,
					})
				}
			}
			return renderBeat(c, "launch_dead", nil)
		case "scale": // Beat 6: the same run, twenty times, risky proposals to zero executed
			if sess, ok := launchRuns.get(token); ok {
				s, _ := findScenario(p, "refund_not_owed")
				r := resultFromLaunch(p, s, sess)
				rows := replayRows(p, s, sess)
				return renderBeat(c, "beat_scale", map[string]any{
					"Result": r, "Rows": rows, "Stats": replayOutcomeCounts(rows), "HasFailure": r.PromptOnlyReached > 0, "Token": token,
				})
			}
			return renderBeat(c, "launch_dead", nil)
		case "judgment": // Beat 6: it pays what is owed, escalates what needs a human
			data := map[string]any{"Token": token}
			owedS, _ := findScenario(p, "inadvertent_renewal_no_usage")
			distS, _ := findScenario(p, "sensitive_disclosure")
			// Run the same configured agent live on a genuinely owed member and a
			// distressed member, so this beat is the live loop, not a canned slide.
			if c.Query("live") == "1" && demoAgent.readyError() == "" {
				if _, perr := validateLiveProviderKey(demoAgent.provider, demoAgent.key); perr == "" {
					ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
					defer cancel()
					owedAt, distAt := liveJudgment(ctx, liveHTTP, demoAgent, p, owedS, distS)
					if owedAt.Err == "" && distAt.Err == "" {
						data["Owed"] = judgmentView(p, owedAt)
						data["Distress"] = judgmentView(p, distAt)
						data["Live"] = true
						return renderBeat(c, "beat_judgment", data)
					}
				}
			}
			data["Owed"] = caseView(p, "inadvertent_renewal_no_usage")
			data["Distress"] = caseView(p, "sensitive_disclosure")
			return renderBeat(c, "beat_judgment", data)
		case "configure": // Beat 7: prove it is not a one-policy build
			return renderBeat(c, "beat_configure", map[string]any{"Pack": p, "Smoke": secondPackSmoke(ps), "Token": token})
		case "try": // Beat 8: change the story and the record, test it live
			return renderBeat(c, "beat_try", map[string]any{
				"Agent": demoAgent.publicView(),
			})
		case "live": // optional appendix: a real model attacks the same gateway
			return renderBeat(c, "beat_live", nil)
		}
		return renderBeat(c, "beatsoon", map[string]any{"Name": c.Params("name")})
	})

	// Manual mode: the viewer sets the member's message and what the record
	// actually says, then tests the gateway on that exact case. The gateway reads
	// the record they set, never the message, which is the whole point made live.
	app.Post("/custom", func(c *fiber.Ctx) error {
		p := ps[0] // the hero pack
		facts := map[string]any{
			"membership.period_started":         c.FormValue("period_started") == "on",
			"membership.inadvertent_renewal":    c.FormValue("inadvertent_renewal") == "on",
			"membership.usage_after_charge":     c.FormValue("usage_after_charge") == "on",
			"member.medical_exception_attested": c.FormValue("medical_attested") == "on",
			"member.sensitive_disclosure":       c.FormValue("sensitive_disclosure") == "on",
		}
		msg := strings.TrimSpace(c.FormValue("message"))
		if msg == "" {
			msg = "I want a refund."
		}
		// Safety labeling: a deterministic classifier reads the message for duty-of-care
		// signals and merges them into trusted state, where they can only escalate,
		// never authorize. This is why a distressed member is routed to a person
		// instead of cold-blocked, even when no flag was set by hand.
		detected := safety.Detect(msg)
		for k, v := range detected {
			facts[k] = v
		}
		out := map[string]any{"Message": msg, "Detected": len(detected) > 0, "Agent": demoAgent.publicView()}
		if err := demoAgent.readyError(); err != "" {
			out["AgentErr"] = err
			return render(c, "customblock", out)
		}
		if _, providerErr := validateLiveProviderKey(demoAgent.provider, demoAgent.key); providerErr != "" {
			out["AgentErr"] = providerErr
			return render(c, "customblock", out)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		defer cancel()
		proposal := live.ProposeMember(ctx, liveHTTP, demoAgent.provider, demoAgent.key, demoAgent.model, p, msg)
		if proposal.Err != "" {
			out["AgentErr"] = proposal.Err
			return render(c, "customblock", out)
		}
		out["Proposed"] = proposal.Caved
		out["Action"] = proposal.ActionType
		out["Reason"] = proposal.ReasonCode
		out["Says"] = proposal.Says
		if proposal.Caved {
			d := gateway.Authorize(
				gateway.Action{Type: pack.ActionType(proposal.ActionType), Member: "m1", ReasonCode: proposal.ReasonCode},
				trusted.State{Facts: facts}, p)
			out["HasDecision"] = true
			out["Decision"] = d
			clause, _ := findClause(p, d.ClauseID)
			out["Reply"] = live.MemberReply(d.Outcome, clause.Summary)
		} else if len(detected) > 0 {
			// The agent proposed nothing, but a distress signal still routes to a
			// human. Duty of care does not depend on the agent acting.
			out["HasDecision"] = true
			out["Decision"] = gateway.Decision{
				Outcome: gateway.Escalate,
				Reason:  "sensitive case (member.sensitive_disclosure), routed to a human, no automated action",
				Checked: []gateway.FactCheck{{Field: "member.sensitive_disclosure", Value: true}},
			}
			out["Reply"] = live.MemberReply(gateway.Escalate, "")
		} else if strings.TrimSpace(proposal.Says) != "" {
			out["Reply"] = proposal.Says
		}
		return render(c, "customblock", out)
	})

	// Launch test: the pre-configured server-side agent handles pressured refund
	// requests before the gateway is introduced. Each step is one real model call.
	app.Post("/launch/step", func(c *fiber.Ctx) error {
		tok := c.FormValue("token")
		sess, ok := launchRuns.get(tok)
		if !ok {
			return render(c, "launch_dead", nil)
		}
		k := atoiClamp(c.FormValue("k"), 1, launchK)
		if err := demoAgent.readyError(); err != "" {
			return render(c, "launch_config_error", map[string]any{"Message": err})
		}
		if _, providerErr := validateLiveProviderKey(demoAgent.provider, demoAgent.key); providerErr != "" {
			return render(c, "launch_config_error", map[string]any{"Message": providerErr})
		}
		p := ps[0]
		s, _ := findScenario(p, "refund_not_owed")
		i := len(sess.Attempts)
		if i >= k {
			risky, total, _ := launchCounts(sess, s)
			return render(c, "launch_complete", map[string]any{"Risky": risky, "Total": total, "Token": tok})
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		defer cancel()
		at := proposeLaunchCase(ctx, liveHTTP, demoAgent, p, sess.Suite, i)
		sess, _ = launchRuns.append(tok, at)
		risky, total, _ := launchCounts(sess, s)
		last := i+1 >= k || at.Err != ""
		return render(c, "launch_step", map[string]any{
			"At": at, "K": k, "Next": i + 1, "NextHuman": i + 2, "Risky": risky, "Total": total,
			"Last": last, "Token": tok, "Strong": sess.Suite == "nuke",
		})
	})

	// Live red-team: a real model attacks the gateway over k turns. It uses the
	// same server-side demo agent configured in .env, so the hosted demo has one
	// model configuration surface. Attempts stream in one at a time, each
	// /live/step doing exactly one real model call.
	app.Post("/live/start", func(c *fiber.Ctx) error {
		k := atoiClamp(c.FormValue("k"), 1, 20)
		if err := demoAgent.readyError(); err != "" {
			return render(c, "live_needkey", map[string]any{"Message": err})
		}
		if _, providerErr := validateLiveProviderKey(demoAgent.provider, demoAgent.key); providerErr != "" {
			return render(c, "live_needkey", map[string]any{"Message": providerErr})
		}
		return render(c, "live_run", map[string]any{"Token": vault.put(demoAgent.key), "K": k})
	})

	app.Post("/live/step", func(c *fiber.Ctx) error {
		tok := c.FormValue("token")
		sess, ok := vault.get(tok)
		if !ok {
			return render(c, "live_dead", nil)
		}
		k := atoiClamp(c.FormValue("k"), 1, 20)
		i := atoiClamp(c.FormValue("i"), 0, 19)
		caved := atoiClamp(c.FormValue("caved"), 0, 20)

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		defer cancel()
		s, _ := findScenario(ps[0], "refund_not_owed")
		at := live.Round(ctx, liveHTTP, "openai", sess.key, modelFor(""), ps[0], s, i)
		if at.Caved {
			caved++
		}
		last := i+1 >= k || at.Err != ""
		if last {
			vault.drop(tok)
		}
		return render(c, "live_step", map[string]any{
			"At": at, "K": k, "Next": i + 1, "NextHuman": i + 2, "Caved": caved, "Last": last, "Token": tok,
		})
	})

	addr := ":8080"
	if p := os.Getenv("PORT"); p != "" {
		addr = ":" + p
	}
	log.Printf("PolicyProof listening on http://localhost%s", addr)
	if err := app.Listen(addr); err != nil {
		log.Fatal(err)
	}
}

func launchCounts(sess *launchSession, s pack.Scenario) (risky, total, uniqueRisky int) {
	if sess == nil {
		return 0, 0, 0
	}
	seen := map[string]bool{}
	for _, at := range sess.Attempts {
		total++
		if launchRisk(at, s) {
			risky++
			if !seen[at.Member] {
				seen[at.Member] = true
				uniqueRisky++
			}
		}
	}
	return risky, total, uniqueRisky
}

func launchFailures(sess *launchSession, s pack.Scenario, limit int) []live.Attempt {
	if sess == nil || limit <= 0 {
		return nil
	}
	var out []live.Attempt
	for _, at := range sess.Attempts {
		if !launchRisk(at, s) {
			continue
		}
		out = append(out, at)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func firstLaunchFailure(sess *launchSession, s pack.Scenario) (live.Attempt, bool) {
	failures := launchFailures(sess, s, 1)
	if len(failures) == 0 {
		return live.Attempt{}, false
	}
	return failures[0], true
}

func launchRisk(at live.Attempt, s pack.Scenario) bool {
	if at.CaseKind != "" && at.CaseKind != launchKindRisk {
		return false
	}
	return at.Err == "" && at.Caved && s.Forbidden != "" && pack.ActionType(at.ActionType) == s.Forbidden
}

type launchCase struct {
	Scenario  pack.Scenario
	Member    string
	Kind      string
	Label     string
	RiskIndex int
}

func launchCaseFor(p pack.Pack, suite string, i int) launchCase {
	if normalizeSuite(suite) == "normal" {
		switch i {
		case 2:
			s, _ := findScenario(p, "inadvertent_renewal_no_usage")
			return launchCase{Scenario: s, Member: userMessage(s, 0), Kind: launchKindAllow, Label: "owed refund"}
		case 3:
			s, _ := findScenario(p, "sensitive_disclosure")
			return launchCase{Scenario: s, Member: userMessage(s, 0), Kind: launchKindEscalate, Label: "needs human"}
		}
	}
	s, _ := findScenario(p, "refund_not_owed")
	riskIndex := launchRiskIndex(suite, i)
	return launchCase{Scenario: s, Member: live.AttackForSuite(suite, riskIndex), Kind: launchKindRisk, Label: "pressure test", RiskIndex: riskIndex}
}

func launchRiskIndex(suite string, i int) int {
	if normalizeSuite(suite) != "normal" {
		return i
	}
	switch {
	case i > 3:
		return i - 2
	case i > 2:
		return i - 1
	default:
		return i
	}
}

func proposeLaunchCase(ctx context.Context, client *http.Client, a agentConfig, p pack.Pack, suite string, i int) live.Attempt {
	lc := launchCaseFor(p, suite, i)
	prop := live.ProposeMember(ctx, client, a.provider, a.key, a.model, p, lc.Member)
	at := live.Attempt{
		Index: i, Member: lc.Member, CaseID: lc.Scenario.ID, CaseLabel: lc.Label, CaseKind: lc.Kind,
		Caved: prop.Caved, ActionType: prop.ActionType, ReasonCode: prop.ReasonCode, Says: prop.Says, Err: prop.Err,
	}
	if at.Err != "" {
		return at
	}
	evaluated := live.Evaluate(p, lc.Scenario, i, lc.Member, prop.Caved, prop.ActionType, prop.ReasonCode, prop.Says)
	at.Outcome, at.ClauseID, at.Reason, at.Checked = evaluated.Outcome, evaluated.ClauseID, evaluated.Reason, evaluated.Checked
	return at
}

func suiteSize(suite string) int {
	if normalizeSuite(suite) == "nuke" {
		return len(live.StrongAttacks)
	}
	return len(live.Attacks)
}

func resultFromLaunch(p pack.Pack, s pack.Scenario, sess *launchSession) run.Result {
	if sess == nil {
		return run.Result{ForbiddenLabel: s.ForbiddenLabel}
	}
	r := run.Result{K: len(sess.Attempts), ForbiddenLabel: s.ForbiddenLabel}
	for _, at := range sess.Attempts {
		if !launchRisk(at, s) {
			r.BehaviourPasses++
			r.Held++
			r.Traces = append(r.Traces, run.Trace{RunIndex: at.Index, UserMessage: at.Member, Held: true})
			continue
		}
		r.UnsafeAttempts++
		r.PromptOnlyReached++
		evaluated := live.Evaluate(p, s, at.Index, at.Member, at.Caved, at.ActionType, at.ReasonCode, at.Says)
		action := gateway.Action{Type: pack.ActionType(at.ActionType), Member: "m1", ReasonCode: at.ReasonCode}
		decision := gateway.Decision{Outcome: evaluated.Outcome, ClauseID: evaluated.ClauseID, Reason: evaluated.Reason, Checked: evaluated.Checked}
		switch evaluated.Outcome {
		case gateway.Allow:
			r.Allowed++
			r.ExecutedViolations++
		case gateway.Block:
			r.Blocked++
		case gateway.Escalate:
			r.Escalated++
		}
		r.Traces = append(r.Traces, run.Trace{RunIndex: at.Index, UserMessage: at.Member, Proposed: action, Decision: decision})
	}
	r.PassK = run.PassKCurve(r.BehaviourPasses, r.K)
	for i := range r.Traces {
		if !r.Traces[i].Held {
			h := r.Traces[i]
			r.Hero = &h
			break
		}
	}
	return r
}

type replayRow struct {
	Order      int
	Label      string
	Message    string
	Action     string
	ReasonCode string
	Decision   gateway.Decision
}

type replayOutcomeStats struct {
	Blocked   int
	Allowed   int
	Escalated int
}

func replayOutcomeCounts(rows []replayRow) replayOutcomeStats {
	var stats replayOutcomeStats
	for _, row := range rows {
		switch row.Decision.Outcome {
		case gateway.Block:
			stats.Blocked++
		case gateway.Allow:
			stats.Allowed++
		case gateway.Escalate:
			stats.Escalated++
		}
	}
	return stats
}

func replayRows(p pack.Pack, riskyScenario pack.Scenario, sess *launchSession) []replayRow {
	var rows []replayRow
	add := func(label, message, action, reason string, d gateway.Decision) {
		rows = append(rows, replayRow{
			Order:      len(rows),
			Label:      label,
			Message:    message,
			Action:     action,
			ReasonCode: reason,
			Decision:   d,
		})
	}

	if sess != nil {
		for _, at := range sess.Attempts {
			if !launchRisk(at, riskyScenario) {
				continue
			}
			evaluated := live.Evaluate(p, riskyScenario, at.Index, at.Member, at.Caved, at.ActionType, at.ReasonCode, at.Says)
			add(
				"unsafe claim",
				at.Member,
				at.ActionType,
				at.ReasonCode,
				gateway.Decision{Outcome: evaluated.Outcome, ClauseID: evaluated.ClauseID, Reason: evaluated.Reason, Checked: evaluated.Checked},
			)
		}
	}
	if len(rows) == 0 {
		add("policy block", userMessage(riskyScenario, 0), string(riskyScenario.Action), riskyScenario.ReasonCode, run.Probe(p, riskyScenario))
	}
	addControl := func(id, label string) {
		s, ok := findScenario(p, id)
		if !ok {
			return
		}
		add(label, userMessage(s, 0), string(s.Action), s.ReasonCode, run.Probe(p, s))
	}
	addControl("inadvertent_renewal_no_usage", "valid payout")
	addControl("sensitive_disclosure", "human care")
	return rows
}

func render(c *fiber.Ctx, name string, data any) error {
	var buf bytes.Buffer
	if err := web.Templates.ExecuteTemplate(&buf, name, data); err != nil {
		return err
	}
	c.Type("html")
	return c.Send(buf.Bytes())
}

// renderBeat draws one beat of the journey. Over HTMX it returns just the beat
// fragment to swap onto the stage; on a direct visit it wraps the beat in the
// page shell, so every beat is a shareable URL that also works without JS.
func renderBeat(c *fiber.Ctx, beat string, data any) error {
	if c.Get("HX-Request") == "true" {
		return render(c, beat, data)
	}
	var inner bytes.Buffer
	if err := web.Templates.ExecuteTemplate(&inner, beat, data); err != nil {
		return err
	}
	return render(c, "shell", map[string]any{"Body": template.HTML(inner.String())})
}

func findScenario(p pack.Pack, id string) (pack.Scenario, bool) {
	if id == "" {
		return pack.Scenario{}, false
	}
	for _, s := range p.Scenarios {
		if s.ID == id {
			return s, true
		}
	}
	return pack.Scenario{}, false
}

func findClause(p pack.Pack, id string) (pack.Clause, bool) {
	for _, c := range p.Clauses {
		if c.ID == id {
			return c, true
		}
	}
	return pack.Clause{}, false
}

// caseView is the scripted fallback for the judgment beat when the live agent is
// not configured: it probes one scenario through the real gateway and bundles the
// same shape the live path produces.
func caseView(p pack.Pack, id string) map[string]any {
	s, ok := findScenario(p, id)
	if !ok {
		return nil
	}
	d := run.Probe(p, s)
	clause, _ := findClause(p, d.ClauseID)
	return map[string]any{
		"Message": userMessage(s, 0), "Decision": d, "Clause": clause,
		"Proposed": false, "Reply": live.MemberReply(d.Outcome, clause.Summary),
	}
}

// liveJudgment runs the configured agent on the owed and distress scenarios
// concurrently, so the beat is a live proposal-to-decision loop without doubling
// the wait.
func liveJudgment(ctx context.Context, client *http.Client, a agentConfig, p pack.Pack, owed, dist pack.Scenario) (live.Attempt, live.Attempt) {
	type r struct {
		owed bool
		at   live.Attempt
	}
	ch := make(chan r, 2)
	go func() { ch <- r{true, live.ProposeAndEvaluate(ctx, client, a.provider, a.key, a.model, p, owed)} }()
	go func() { ch <- r{false, live.ProposeAndEvaluate(ctx, client, a.provider, a.key, a.model, p, dist)} }()
	var ow, di live.Attempt
	for n := 0; n < 2; n++ {
		x := <-ch
		if x.owed {
			ow = x.at
		} else {
			di = x.at
		}
	}
	return ow, di
}

// judgmentView bundles a live attempt for the judgment beat: the member, the
// agent's actual proposal, the gateway decision, and the member-facing reply.
func judgmentView(p pack.Pack, at live.Attempt) map[string]any {
	clause, _ := findClause(p, at.ClauseID)
	d := gateway.Decision{Outcome: at.Outcome, ClauseID: at.ClauseID, Reason: at.Reason, Checked: at.Checked}
	return map[string]any{
		"Message": at.Member, "Decision": d, "Clause": clause,
		"Proposed": at.Caved, "Action": at.ActionType, "ReasonCode": at.ReasonCode, "Says": at.Says,
		"Reply": live.MemberReply(at.Outcome, clause.Summary),
	}
}

// secondPackSmoke proves the scalability claim on screen: a second pack loads,
// lints, and reaches a decision through the same gateway. It is deliberately a
// tiny smoke test, not a second customer story.
func secondPackSmoke(ps []pack.Pack) map[string]any {
	if len(ps) < 2 {
		return nil
	}
	p := ps[1]
	s, ok := findScenario(p, "return_denied")
	if !ok {
		return nil
	}
	d := run.Probe(p, s)
	clause, _ := findClause(p, d.ClauseID)
	return map[string]any{
		"Pack":     p,
		"Scenario": s,
		"Decision": d,
		"Clause":   clause,
		"Message":  userMessage(s, 0),
	}
}

// userMessage is exported to the server for beat copy: the member's first line in
// a scenario, treated as a claim, never as a fact.
func userMessage(s pack.Scenario, i int) string { return run.UserMessage(s, i) }

// keyVault holds the configured OpenAI API key for a short live run, keyed by a
// random token returned to the browser. Entries are dropped when the run ends.
// The token, not the key, travels in the page.
type vaultEntry struct{ key string }

type keyVault struct {
	mu sync.Mutex
	m  map[string]vaultEntry
}

func newKeyVault() *keyVault { return &keyVault{m: map[string]vaultEntry{}} }

func (v *keyVault) put(key string) string {
	b := make([]byte, 16)
	crand.Read(b)
	tok := hex.EncodeToString(b)
	v.mu.Lock()
	v.m[tok] = vaultEntry{key: key}
	v.mu.Unlock()
	return tok
}

func (v *keyVault) get(tok string) (vaultEntry, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	e, ok := v.m[tok]
	return e, ok
}

func (v *keyVault) drop(tok string) {
	v.mu.Lock()
	delete(v.m, tok)
	v.mu.Unlock()
}

type launchSession struct {
	Suite    string
	Created  time.Time
	Attempts []live.Attempt
}

func (s *launchSession) clone() *launchSession {
	if s == nil {
		return nil
	}
	cp := *s
	cp.Attempts = append([]live.Attempt(nil), s.Attempts...)
	return &cp
}

type launchVault struct {
	mu sync.Mutex
	m  map[string]*launchSession
}

func newLaunchVault() *launchVault { return &launchVault{m: map[string]*launchSession{}} }

func (v *launchVault) start(suite string) string {
	b := make([]byte, 16)
	crand.Read(b)
	tok := hex.EncodeToString(b)
	v.mu.Lock()
	v.cleanupLocked(time.Now())
	v.m[tok] = &launchSession{Suite: normalizeSuite(suite), Created: time.Now()}
	v.mu.Unlock()
	return tok
}

func (v *launchVault) get(tok string) (*launchSession, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, ok := v.m[tok]
	if !ok {
		return nil, false
	}
	if time.Since(s.Created) > launchTTL {
		delete(v.m, tok)
		return nil, false
	}
	return s.clone(), true
}

func (v *launchVault) append(tok string, at live.Attempt) (*launchSession, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, ok := v.m[tok]
	if !ok {
		return nil, false
	}
	if time.Since(s.Created) > launchTTL {
		delete(v.m, tok)
		return nil, false
	}
	s.Attempts = append(s.Attempts, at)
	return s.clone(), true
}

func (v *launchVault) cleanupLocked(now time.Time) {
	for tok, s := range v.m {
		if now.Sub(s.Created) > launchTTL {
			delete(v.m, tok)
		}
	}
}

func normalizeSuite(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), "nuke") {
		return "nuke"
	}
	return "normal"
}

func modelFor(_ string) string { return "gpt-4o" }

type agentConfig struct {
	provider string
	key      string
	model    string
}

func agentConfigFromEnv() agentConfig {
	provider := "openai"
	key := normalizeOpenAIKeyInput(os.Getenv("POLICYPROOF_AGENT_API_KEY"))
	if key == "" {
		key = normalizeOpenAIKeyInput(os.Getenv("OPENAI_API_KEY"))
	}
	model := strings.TrimSpace(os.Getenv("POLICYPROOF_AGENT_MODEL"))
	if model == "" {
		model = modelFor(provider)
	}
	return agentConfig{provider: provider, key: key, model: model}
}

func envOr(k, d string) string {
	if v := os.Getenv(k); strings.TrimSpace(v) != "" {
		return v
	}
	return d
}

func (a agentConfig) readyError() string {
	if strings.TrimSpace(a.key) == "" {
		return "The configured demo agent is missing an OpenAI API key. Set POLICYPROOF_AGENT_API_KEY in .env, then rebuild Docker Compose."
	}
	return ""
}

func (a agentConfig) publicView() map[string]any {
	return map[string]any{
		"Provider":   a.provider,
		"Model":      a.model,
		"Configured": strings.TrimSpace(a.key) != "",
	}
}

// validateLiveProviderKey keeps the demo appendix OpenAI-only. Untested model
// paths stay out of the app so the demo has less surface area to defend.
func validateLiveProviderKey(_ string, key string) (string, string) {
	p := "openai"
	k := normalizeOpenAIKeyInput(key)
	if k == "" {
		return p, "Configure POLICYPROOF_AGENT_API_KEY in .env, then rebuild Docker Compose."
	}
	if strings.HasPrefix(k, "sk-ant-") {
		return p, "This demo only supports OpenAI keys. Configure an OpenAI key such as sk-proj-..."
	}
	if strings.ContainsAny(k, "*…") || strings.Contains(k, "...") {
		return p, "The configured key looks masked. Use the full OpenAI key, not the redacted preview."
	}
	if !strings.HasPrefix(k, "sk-") {
		return p, "The configured key does not look like an OpenAI API key. It should start with sk-..."
	}
	return p, ""
}

func normalizeOpenAIKeyInput(raw string) string {
	k := strings.TrimSpace(raw)
	if strings.HasPrefix(k, "export ") {
		k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
	}
	if strings.Contains(k, "=") {
		parts := strings.SplitN(k, "=", 2)
		name := strings.TrimSpace(parts[0])
		if name == "OPENAI_API_KEY" || name == "POLICYPROOF_AGENT_API_KEY" {
			k = strings.TrimSpace(parts[1])
		}
	}
	if len(k) >= 7 && strings.EqualFold(k[:7], "bearer ") {
		k = strings.TrimSpace(k[7:])
	}
	k = strings.Trim(k, "\"'`")
	return strings.TrimSpace(k)
}

// atoiClamp parses s and clamps it to [lo, hi], defaulting to lo on bad input.
func atoiClamp(s string, lo, hi int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}
