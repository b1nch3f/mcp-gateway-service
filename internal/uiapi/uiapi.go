// Package uiapi is the gateway's API for the chat UI and admins (design §4,
// §7, §10). It runs on its own port, separate from the agent endpoint, and
// accepts only tokens the chat UI obtained for this API. Agent tokens are
// meant for another audience and are refused.
//
//	GET  /ui/requests/{id}           approval card data and a fresh challenge
//	POST /ui/requests/{id}/reject    reject your own pending request
//	POST /ui/enrolment/begin         {"code"} -> passkey creation options
//	POST /ui/enrolment/finish        {"session_id","credential"}
//	POST /admin/enrolment-codes      {"person_id"}           user admins only
//	PUT  /admin/servers/{server}     {"url"}                 rule admins only
//	PUT  /admin/servers/{server}/tools/{tool}               rule admins only
package uiapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"mcp-gateway-service/internal/auth"
	"mcp-gateway-service/internal/confirm"
	"mcp-gateway-service/internal/store"
)

// Verifier verifies bearer tokens for this API's audience.
type Verifier interface {
	Verify(ctx context.Context, raw string) (auth.Identity, error)
}

// Handler serves the chat UI and admin API.
type Handler struct {
	Verifier Verifier
	// ClientID is the only client whose tokens are accepted (the token's azp).
	ClientID string
	// AllowedOrigin is the chat UI's exact origin, for CORS.
	AllowedOrigin string
	Confirm       *confirm.Service
	Store         *store.Store
	Log           *slog.Logger
}

// Routes returns the API's handler.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ui/requests/{id}", h.person(h.viewRequest))
	mux.HandleFunc("POST /ui/requests/{id}/reject", h.person(h.reject))
	mux.HandleFunc("POST /ui/enrolment/begin", h.person(h.beginEnrolment))
	mux.HandleFunc("POST /ui/enrolment/finish", h.person(h.finishEnrolment))
	mux.HandleFunc("POST /admin/enrolment-codes", h.admin(store.RoleUserAdmin, h.issueCode))
	mux.HandleFunc("PUT /admin/servers/{server}", h.admin(store.RoleRuleAdmin, h.putServer))
	mux.HandleFunc("PUT /admin/servers/{server}/tools/{tool}", h.admin(store.RoleRuleAdmin, h.putTool))
	return h.cors(mux)
}

func (h *Handler) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

// cors allows only the chat UI's exact origin. Requests carry bearer tokens,
// not cookies, so cross-site requests cannot act as the employee.
func (h *Handler) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" && o == h.AllowedOrigin {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

type personHandler func(w http.ResponseWriter, r *http.Request, personID string)

// person checks the token and returns the signed-in person's ID.
func (h *Handler) person(next personHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := auth.FromAuthorizationHeader(r.Header.Get("Authorization"))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "sign in required")
			return
		}
		id, err := h.Verifier.Verify(r.Context(), raw)
		if err != nil || id.AgentID != h.ClientID || !id.HasEmployee() {
			writeError(w, http.StatusUnauthorized, "sign in required")
			return
		}
		next(w, r, id.EmployeeID)
	}
}

// admin additionally requires the person's single role.
func (h *Handler) admin(role store.Role, next personHandler) http.HandlerFunc {
	return h.person(func(w http.ResponseWriter, r *http.Request, personID string) {
		p, err := h.Store.GetPerson(r.Context(), personID)
		if err != nil || !p.Active || p.Role != role {
			writeError(w, http.StatusForbidden, "this needs the "+string(role)+" role")
			return
		}
		next(w, r, personID)
	})
}

func (h *Handler) viewRequest(w http.ResponseWriter, r *http.Request, personID string) {
	view, err := h.Confirm.ViewRequest(r.Context(), personID, r.PathValue("id"))
	if errors.Is(err, confirm.ErrNotFound) || errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, confirm.ErrNotFound.Error())
		return
	}
	if err != nil {
		h.internal(w, "view request", err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (h *Handler) reject(w http.ResponseWriter, r *http.Request, personID string) {
	err := h.Confirm.Reject(r.Context(), personID, r.PathValue("id"))
	if errors.Is(err, confirm.ErrNotPending) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		h.internal(w, "reject", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"state": "REJECTED"})
}

func (h *Handler) beginEnrolment(w http.ResponseWriter, r *http.Request, personID string) {
	var body struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	sessionID, creation, err := h.Confirm.BeginEnrolment(r.Context(), personID, body.Code)
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusForbidden, "the enrolment code is wrong, used, expired or for someone else")
		return
	}
	if err != nil {
		h.internal(w, "begin enrolment", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session_id": sessionID, "options": creation})
}

func (h *Handler) finishEnrolment(w http.ResponseWriter, r *http.Request, personID string) {
	var body struct {
		SessionID  string          `json:"session_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	err := h.Confirm.FinishEnrolment(r.Context(), personID, body.SessionID, body.Credential)
	switch {
	case errors.Is(err, confirm.ErrVerification):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusForbidden, "the enrolment session or code is used or expired")
	case err != nil:
		h.internal(w, "finish enrolment", err)
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "ENROLLED"})
	}
}

func (h *Handler) issueCode(w http.ResponseWriter, r *http.Request, adminID string) {
	var body struct {
		PersonID string `json:"person_id"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	code, expires, err := h.Confirm.IssueCode(r.Context(), adminID, body.PersonID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Give the code to the employee through a trusted channel, never an agent.
	writeJSON(w, http.StatusOK, map[string]any{"code": code, "expires_at": expires.UTC().Format(time.RFC3339)})
}

func (h *Handler) putServer(w http.ResponseWriter, r *http.Request, adminID string) {
	var body struct {
		URL string `json:"url"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if err := h.Store.UpsertServer(r.Context(), adminID, store.Server{ID: r.PathValue("server"), URL: body.URL}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "SAVED"})
}

type toolBody struct {
	Description         string               `json:"description"`
	InputSchema         json.RawMessage      `json:"input_schema"`
	Setting             store.Setting        `json:"setting"`
	AllowedAgents       []string             `json:"allowed_agents"`
	ExpirySeconds       int                  `json:"expiry_seconds"`
	PollIntervalSeconds int                  `json:"poll_interval_seconds"`
	NotifyOnRun         bool                 `json:"notify_on_run"`
	Sensitive           bool                 `json:"sensitive"`
	AllowPIIInResults   bool                 `json:"allow_pii_in_results"`
	PIIExemptions       []store.PIIExemption `json:"pii_exemptions"`
}

func (h *Handler) putTool(w http.ResponseWriter, r *http.Request, adminID string) {
	var b toolBody
	if !readJSON(w, r, &b) {
		return
	}
	err := h.Store.UpsertTool(r.Context(), adminID, store.Tool{
		ServerID: r.PathValue("server"), Name: r.PathValue("tool"), Description: b.Description,
		InputSchema: b.InputSchema, Setting: b.Setting, AllowedAgents: b.AllowedAgents,
		ExpirySeconds: b.ExpirySeconds, PollIntervalSeconds: b.PollIntervalSeconds, NotifyOnRun: b.NotifyOnRun,
		Sensitive: b.Sensitive, AllowPIIInResults: b.AllowPIIInResults, PIIExemptions: b.PIIExemptions,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "SAVED"})
}

func (h *Handler) internal(w http.ResponseWriter, what string, err error) {
	h.log().Error(what, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err == nil {
		dec := json.NewDecoder(bytesReader(body))
		dec.DisallowUnknownFields()
		err = dec.Decode(v)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
