package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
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
	connection, err := listener.Accept(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer connection.CloseWithError(0, "done")
	fmt.Println("status_peer_handshake=passed")
	stream, err := connection.AcceptStream(ctx)
	if err != nil {
		log.Fatal(err)
	}
	payload, err := io.ReadAll(stream)
	if err != nil {
		log.Fatal(err)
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
			"flags_v1":       []int{1},
		},
	}
	if err := json.NewEncoder(stream).Encode(response); err != nil {
		log.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		log.Fatal(err)
	}
	fmt.Println("status_peer_request_validated=passed")
	fmt.Println("status_peer_response_sent=passed")
}
