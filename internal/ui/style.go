package ui

import (
	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/integration"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/preflight"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

// st is how menus, tables and the summary are coloured. It is asked for at every
// use because a tool that shared the console may have left it in another mode,
// and because Settings can change the display.
func (p *prompter) st() console.Style {
	if p == nil || p.style == nil {
		return console.Style{}
	}
	return p.style()
}

// paintReady colours text by the readiness of a tool or task.
func paintReady(st console.Style, s preflight.State, text string) string {
	switch s {
	case preflight.Ready:
		return st.Good(text)
	case preflight.NotApplicable:
		return st.Info(text)
	}
	return st.Attention(text)
}

func paintUpdate(st console.Style, s toolmgr.UpdateState) string {
	text := string(s)
	switch s {
	case toolmgr.UpdateUpToDate:
		return st.Good(text)
	case toolmgr.UpdateFailed:
		return st.Bad(text)
	case toolmgr.UpdateNotApplicable, toolmgr.UpdateElsewhere, toolmgr.UpdateFrozen:
		return st.Info(text)
	}
	return st.Attention(text)
}

func paintIntegration(st console.Style, s integration.State) string {
	switch s {
	case integration.Approved:
		return st.Good(string(s))
	case integration.Disabled:
		return st.Info(string(s))
	}
	return st.Attention(string(s))
}

func paintCampaign(st console.Style, s model.CampaignStatus) string {
	switch s {
	case model.CampaignCompleted:
		return st.Good(string(s))
	case model.CampaignFailed:
		return st.Bad(string(s))
	case model.CampaignInterrupted, model.CampaignCompletedWithErros:
		return st.Attention(string(s))
	}
	return string(s)
}

// paintCount colours a count unless it is zero: nothing happened, nothing to see.
func paintCount(n int, text string, paint func(string) string) string {
	if n == 0 {
		return text
	}
	return paint(text)
}
