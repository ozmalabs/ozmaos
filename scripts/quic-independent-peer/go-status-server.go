package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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
	if os.Getenv("OZMA_STATUS_EXPECT_NO_CONNECTION") == "1" && os.Getenv("OZMA_STATUS_EXPECT_NO_REQUEST") == "1" {
		log.Fatal("no-connection and no-request expectations are mutually exclusive")
	}
	if os.Getenv("OZMA_STATUS_EXPECT_NO_CONNECTION") == "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		connection, acceptErr := listener.Accept(ctx)
		if acceptErr == nil {
			_ = connection.CloseWithError(1, "unexpected connection")
			log.Fatal("unexpected QUIC connection for pre-connect profile denial")
		}
		if ctx.Err() == nil {
			log.Fatalf("peer accept failed before bounded no-connection observation: %v", acceptErr)
		}
		fmt.Println("status_peer_no_connection=passed")
		return
	}
	if os.Getenv("OZMA_STATUS_EXPECT_NO_REQUEST") == "1" {
		acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer acceptCancel()
		connection, acceptErr := listener.Accept(acceptCtx)
		if acceptErr != nil {
			if acceptCtx.Err() != nil {
				log.Fatal("no QUIC handshake observed for post-connect denial")
			}
			// A wrong pin may cause the client to abort during TLS verification.
			fmt.Printf("status_peer_handshake_aborted=observed error=%q\n", acceptErr.Error())
			fmt.Println("status_peer_no_status_request=passed")
			return
		}
		fmt.Println("status_peer_handshake=passed")
		streamCtx, streamCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer streamCancel()
		stream, streamErr := connection.AcceptStream(streamCtx)
		if streamErr == nil {
			_ = stream.Close()
			_ = connection.CloseWithError(1, "unexpected status request")
			log.Fatal("unexpected StatusRead stream for denied peer")
		}
		if streamCtx.Err() == nil {
			var appErr *quic.ApplicationError
			if errors.As(streamErr, &appErr) && appErr.ErrorCode == quic.ApplicationErrorCode(quic.NoError) {
				fmt.Println("status_peer_no_status_request=passed reason=peer_closed_without_stream")
				return
			}
			log.Fatalf("status stream failed without reaching the bounded deadline: %v", streamErr)
		}
		_ = connection.CloseWithError(0, "no status request expected")
		fmt.Println("status_peer_no_status_request=passed")
		return
	}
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
