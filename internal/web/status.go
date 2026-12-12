package web

import (
	"errors"
	"net/http"

	"goward/internal/store"
)

// Messages shown to a visitor. They never carry store error text, so an error
// page cannot leak internals.
const (
	msgValidation    = "输入不合法，请检查后重试。"
	msgTargetAddress = "请填写目标地址和端口，例如 target.com:25565。"
	msgTargetDNS     = "无法解析目标域名，请检查拼写和 DNS 记录。"
	msgTargetNetwork = "目标必须是可转发的公网地址，请检查域名或 IP。"
	msgEnabledQuota  = "已达到启用上限。可以仅保存，或暂停一条通道后再启用。"
	msgForbidden     = "没有权限执行该操作。"
	msgNotFound      = "找不到对应的记录，可能已被删除。"
	msgNoPage        = "页面不存在。"
	msgQuota         = "超配额：已达到上限，请先暂停或删除多余的转发。"
	msgQuotaLower    = "超配额：新上限低于当前占用，请先停用或删除多余的规则。"
	msgPortPool      = "端口池耗尽：暂时没有可分配的入口端口，请联系管理员。"
	msgConflict      = "状态冲突：当前状态不允许该操作，请刷新页面后重试。"
	msgCSRF          = "请求校验失败，请刷新页面后重试。"
	msgInternal      = "服务器内部错误，请稍后再试。"
	msgLoginFailed   = "用户名或密码不正确。"
)

// storeMessage maps a store error to a status code and a Chinese message.
func storeMessage(err error) (int, string) {
	switch {
	case errors.Is(err, store.ErrTargetAddress):
		return http.StatusBadRequest, msgTargetAddress
	case errors.Is(err, store.ErrTargetDNS):
		return http.StatusBadRequest, msgTargetDNS
	case errors.Is(err, store.ErrTargetNetwork):
		return http.StatusBadRequest, msgTargetNetwork
	case errors.Is(err, store.ErrEnabledQuota):
		return http.StatusConflict, msgEnabledQuota
	case errors.Is(err, store.ErrValidation):
		return http.StatusBadRequest, msgValidation
	case errors.Is(err, store.ErrForbidden):
		return http.StatusForbidden, msgForbidden
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, msgNotFound
	case errors.Is(err, store.ErrQuota):
		return http.StatusConflict, msgQuota
	case errors.Is(err, store.ErrPortPoolExhausted):
		return http.StatusConflict, msgPortPool
	case errors.Is(err, store.ErrConflict):
		return http.StatusConflict, msgConflict
	default:
		return http.StatusInternalServerError, msgInternal
	}
}

// Status labels.
const (
	labelDeleting   = "删除中"
	labelFailed     = "失败／状态未知"
	labelListening  = "已监听"
	labelEnabling   = "启用中"
	labelPaused     = "已暂停"
	labelStopping   = "停用中"
	unverifiedReach = "未验证"
)

// statusView is the label of a rule plus the class the stylesheet paints it
// with.
type statusView struct {
	Label string
	Class string // ok, pending, bad or muted
}

// statusOf maps recorded intent and the last state confirmed against GOST to
// the single label a row shows. The order matters: deleting wins over
// everything, and a rule is only called listening once GOST confirmed it.
func statusOf(r store.Rule) statusView {
	switch {
	case r.Desired == store.DesiredDeleting:
		return statusView{Label: labelDeleting, Class: "pending"}
	case r.Actual == store.ActualFailed,
		r.Actual == store.ActualUnknown,
		r.LastError != "" && r.Actual != store.ActualListening:
		return statusView{Label: labelFailed, Class: "bad"}
	case r.Desired == store.DesiredEnabled && r.Actual == store.ActualListening:
		return statusView{Label: labelListening, Class: "ok"}
	case r.Desired == store.DesiredEnabled:
		return statusView{Label: labelEnabling, Class: "pending"}
	case r.Desired == store.DesiredPaused && r.Actual == store.ActualStopped:
		return statusView{Label: labelPaused, Class: "muted"}
	default:
		return statusView{Label: labelStopping, Class: "pending"}
	}
}
