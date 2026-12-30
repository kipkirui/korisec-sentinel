package main

import "os"

// defaultAgent returns the source-agent tag used on emitted events, honoring
// KORISEC_SOURCE_AGENT.
func defaultAgent() string {
	if v := os.Getenv("KORISEC_SOURCE_AGENT"); v != "" {
		return v
	}
	return "go-collector"
}

// ingestBase returns the ingest API base URL from KORISEC_INGEST_BASE.
func ingestBase() string {
	if v := os.Getenv("KORISEC_INGEST_BASE"); v != "" {
		return v
	}
	return "http://localhost:8081"
}
