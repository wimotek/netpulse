package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/wimotek/netpulse/internal/panel"
	"github.com/wimotek/netpulse/internal/store"
)

func (s *Server) handlePanelListRuntimes(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	runtimes := s.panel.ListRuntimes(r.Context(), nodeID)
	writeJSON(w, http.StatusOK, map[string]any{"runtimes": runtimes})
}

func (s *Server) handlePanelRuntimeExtensions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"templates": panel.ListRuntimeExtensionTemplates()})
}

func (s *Server) handlePanelCreateRuntime(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		panel.CreateRuntimeInput
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	rt, err := s.panel.CreateRuntime(r.Context(), nodeID, body.CreateRuntimeInput)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "RUNTIME_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s/%s", nodeID, rt.Language, rt.Name),
		Details:  fmt.Sprintf("Created runtime container %s (%s) at %s", rt.ContainerName, rt.Image, rt.Directory),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"runtime": rt})
}

func (s *Server) handlePanelUpdateRuntime(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var body struct {
		NodeID string `json:"nodeId"`
		panel.CreateRuntimeInput
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	rt, err := s.panel.UpdateRuntime(r.Context(), nodeID, id, body.CreateRuntimeInput)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "不存在") {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "RUNTIME_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s/%s", rt.NodeID, rt.Language, rt.Name),
		Details:  fmt.Sprintf("Updated runtime %s (mode=%s upstream=%s)", rt.Name, rt.RuntimeMode, rt.UpstreamAddress),
	})
	writeJSON(w, http.StatusOK, map[string]any{"runtime": rt})
}

func (s *Server) handlePanelRuntimeAction(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	action := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "action")))
	var body struct {
		NodeID string `json:"nodeId"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)
	nodeID := resolveNodeID(r, body.NodeID)

	rt, err := s.panel.ControlRuntime(r.Context(), nodeID, id, action)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "不存在") {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "RUNTIME_" + strings.ToUpper(action),
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s/%s", rt.NodeID, rt.Language, rt.Name),
		Details:  fmt.Sprintf("Action %s completed -> %s", action, rt.Status),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "runtime": rt})
}

func (s *Server) handlePanelDeleteRuntime(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	nodeID := resolveNodeID(r, "")
	if err := s.panel.DeleteRuntime(r.Context(), nodeID, id); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "不存在") {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "RUNTIME_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", nodeID, id),
		Details:  "Removed runtime container and record (directory preserved)",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePanelCleanRuntimeCache(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)
	nodeID := resolveNodeID(r, body.NodeID)
	msg, err := s.panel.CleanRuntimeBuildCache(r.Context(), nodeID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "RUNTIME_CACHE_CLEANED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   nodeID,
		Details:  msg,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}
