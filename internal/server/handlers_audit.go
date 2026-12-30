package server

import (
	"fmt"
	"net/http"
	"strconv"
	"time"
)

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request, _, _ string) {
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	events, err := s.store.ListAuditLogs(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load audit logs")
		return
	}
	chain, err := s.store.VerifyAuditChain()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to verify audit hash chain")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"chain":  chain,
	})
}

func (s *Server) handleVerifyAuditChain(w http.ResponseWriter, r *http.Request, _, _ string) {
	chain, err := s.store.VerifyAuditChain()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to verify audit hash chain")
		return
	}
	writeJSON(w, http.StatusOK, chain)
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request, _, _ string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan string, 16)
	s.sseMu.Lock()
	s.sseClients[ch] = struct{}{}
	s.sseMu.Unlock()
	defer func() {
		s.sseMu.Lock()
		delete(s.sseClients, ch)
		s.sseMu.Unlock()
	}()

	fmt.Fprintf(w, "event: connected\ndata: ok\n\n")
	flusher.Flush()

	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			fmt.Fprintf(w, "event: update\ndata: %s\n\n", ev)
			flusher.Flush()
		case <-ping.C:
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
