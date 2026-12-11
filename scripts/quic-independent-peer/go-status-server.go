package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"time"

	quic "github.com/quic-go/quic-go"
)

type request struct {
	ProtocolVersion uint32 `json:"protocol_version"`
	RequestID       string `json:"request_id"`
	Operation       string `json:"operation"`
	Payload         struct {
		Profile string `json:"profile"`
	} `json:"payload"`
}

func main() {
	certificate, err := tls.LoadX509KeyPair("/server-cert.pem", "/server-key.pem")
	if err != nil {
		log.Fatal(err)
	}
	listener, err := quic.ListenAddr("0.0.0.0:4444", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"ozma-status/1"},
		MinVersion:   tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: false})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("status_peer_listening=passed")
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	flagsV1 := []int{1}
	if configured := os.Getenv("OZMA_STATUS_FLAGS_V1"); configured != "" {
		flag, parseErr := strconv.Atoi(configured)
		if parseErr != nil || flag < 0 || flag > 255 {
			log.Fatalf("invalid OZMA_STATUS_FLAGS_V1: %q", configured)
		}
		flagsV1 = []int{flag}
	}
	requests := 1
	if configured := os.Getenv("OZMA_STATUS_MAX_REQUESTS"); configured != "" {
		requests, err = strconv.Atoi(configured)
		if err != nil || requests < 1 || requests > 16 {
			log.Fatalf("invalid OZMA_STATUS_MAX_REQUESTS: %q", configured)
		}
	}
	for i := 0; i < requests; i++ {
		connection, acceptErr := listener.Accept(ctx)
		if acceptErr != nil {
			log.Fatal(acceptErr)
		}
		fmt.Printf("status_peer_handshake=passed request_index=%d\n", i+1)
		stream, streamErr := connection.AcceptStream(ctx)
		if streamErr != nil {
			log.Fatal(streamErr)
		}
		payload, readErr := io.ReadAll(stream)
		if readErr != nil {
			log.Fatal(readErr)
		}
		var req request
		if err := json.Unmarshal(payload, &req); err != nil || req.ProtocolVersion != 1 || req.Operation != "status_read" || req.Payload.Profile != "org.ozma.indicators/1" || req.RequestID == "" {
			log.Fatalf("invalid StatusRead request: %s", payload)
		}
		peerTime := time.Now()
		capturedAt := peerTime.Add(-5 * time.Second)
		fmt.Printf("status_peer_clock_ms=%d\n", peerTime.UnixMilli())
		fmt.Printf("status_peer_captured_at_ms=%d offset_ms=5000\n", capturedAt.UnixMilli())
		response := map[string]any{
			"protocol_version": 1,
			"request_id":       req.RequestID,
			"result": map[string]any{
				"profile":        req.Payload.Profile,
				"generation":     7,
				"sequence":       19,
				"captured_at_ms": capturedAt.UnixMilli(),
				"flags_v1":       flagsV1,
			},
		}
		if err := json.NewEncoder(stream).Encode(response); err != nil {
			log.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			log.Fatal(err)
		}
		_ = connection.CloseWithError(0, "done")
		fmt.Printf("status_peer_request_validated=passed request_index=%d\n", i+1)
		fmt.Printf("status_peer_response_sent=passed request_index=%d\n", i+1)
	}
}
