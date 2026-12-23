package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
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

const (
	bootstrapMagic         = "OZMB"
	bootstrapVersion       = 1
	bootstrapHeaderSize    = 8
	bootstrapMaxPayload    = 513
	bootstrapOffer         = 0x01
	bootstrapSelect        = 0x02
	bootstrapConfirm       = 0x03
	bootstrapReady         = 0x04
	bootstrapNoCommon      = 0x05
	statusMappingProfileID = "b78f7dc40b6d5ee98f3bf57a29e9760c2cac2bd55e0d8b4c7353aad8d0f108b4"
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
	if os.Getenv("OZMA_STATUS_RENEW") == "1" {
		serveRenewal(ctx, listener)
		return
	}
	if os.Getenv("OZMA_STATUS_PUSH") == "1" {
		servePush(ctx, listener, os.Getenv("OZMA_STATUS_REVOKE_AFTER_PUSH") == "1")
		return
	}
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
	mappingMode := os.Getenv("OZMA_STATUS_MAPPING_MODE")
	if mappingMode != "" && mappingMode != "ready" && mappingMode != "no-common-profile" {
		log.Fatalf("invalid OZMA_STATUS_MAPPING_MODE: %q", mappingMode)
	}
	if mappingMode != "" && requests != 1 {
		log.Fatal("mapping bootstrap supports exactly one StatusRead request per connection")
	}
	if mappingMode != "" {
		connection, acceptErr := listener.Accept(ctx)
		if acceptErr != nil {
			log.Fatal(acceptErr)
		}
		const connectionIndex = 1
		fmt.Printf("status_peer_handshake=passed request_index=1 peer_connection=%d\n", connectionIndex)
		if err := serveMappedConnection(ctx, connection, connectionIndex, mappingMode, flagsV1); err != nil {
			_ = connection.CloseWithError(1, "mapping/status transaction failed")
			log.Fatal(err)
		}
		return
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
		sequence := 19
		if os.Getenv("OZMA_STATUS_SUBSCRIPTION") == "1" {
			sequence += i
		}
		response := map[string]any{
			"protocol_version": 1,
			"request_id":       req.RequestID,
			"result": map[string]any{
				"profile":        req.Payload.Profile,
				"generation":     7,
				"sequence":       sequence,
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
		// Stream.Close queues FIN. Closing the connection immediately can
		// discard the response before the kernel reader receives it.
		select {
		case <-connection.Context().Done():
		case <-ctx.Done():
			log.Fatal("status client did not close after response")
		}
		fmt.Printf("status_peer_request_validated=passed request_index=%d\n", i+1)
		fmt.Printf("status_peer_response_sent=passed request_index=%d\n", i+1)
	}
	if os.Getenv("OZMA_STATUS_SUBSCRIPTION") == "1" {
		conn, err := listener.Accept(ctx)
		if err != nil {
			log.Fatal(err)
		}
		observe, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		if _, err := conn.AcceptStream(observe); err == nil {
			log.Fatal("unexpected fourth status request")
		}
		fmt.Println("subscription_revoked_no_stream=passed")
	}
}

// Renewal mode accepts exactly two separate authenticated QUIC connections;
// each connection carries one bounded three-frame push stream.
func serveRenewal(ctx context.Context, listener *quic.Listener) {
	for session := 0; session < 2; session++ {
		connection, err := listener.Accept(ctx)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("status_peer_renewal_connection=%d\n", session+1)
		if session == 1 && os.Getenv("OZMA_STATUS_REVOKE_BETWEEN_SESSIONS") == "1" {
			observe, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			if _, err := connection.AcceptStream(observe); err == nil || connection.Context().Err() == nil {
				log.Fatal("revoked renewal opened a stream or failed to close")
			}
			fmt.Println("revoked_renewal_no_stream=passed")
			return
		}
		stream, err := connection.AcceptStream(ctx)
		if err != nil {
			log.Fatal(err)
		}
		var req request
		if err := json.NewDecoder(io.LimitReader(stream, 4096)).Decode(&req); err != nil || req.ProtocolVersion != 1 || req.Operation != "status_push" || req.Payload.Profile != "org.ozma.indicators/1" || req.RequestID == "" {
			log.Fatal("invalid renewed push request")
		}
		for i := 0; i < 3; i++ {
			captured := time.Now().Add(-5 * time.Second).UnixMilli()
			sequence := 19 + session*3 + i
			stale := session == 1 && os.Getenv("OZMA_STATUS_STALE") == "1"
			if stale {
				sequence = 21
			}
			body, _ := json.Marshal(map[string]any{"protocol_version": 1, "request_id": req.RequestID, "result": map[string]any{"profile": req.Payload.Profile, "generation": 7, "sequence": sequence, "captured_at_ms": captured, "flags_v1": []int{1}}})
			frame := append([]byte{}, byte(len(body)>>24), byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
			frame = append(frame, body...)
			if _, err := stream.Write(frame); err != nil {
				log.Fatal(err)
			}
			if stale {
				fmt.Println("replayed_cursor=7:21")
				break
			}
			if i < 2 {
				time.Sleep(200 * time.Millisecond)
			}
		}
		select {
		case <-connection.Context().Done():
		case <-ctx.Done():
			log.Fatal("renewal client did not close")
		}
	}
	fmt.Println("status_peer_renewal_sessions=2")
}

func servePush(ctx context.Context, listener *quic.Listener, revoke bool) {
	connection, err := listener.Accept(ctx)
	if err != nil {
		log.Fatal(err)
	}
	stream, err := connection.AcceptStream(ctx)
	if err != nil {
		log.Fatal(err)
	}
	var req request
	if err := json.NewDecoder(io.LimitReader(stream, 4096)).Decode(&req); err != nil || req.ProtocolVersion != 1 || req.Operation != "status_push" || req.Payload.Profile != "org.ozma.indicators/1" {
		log.Fatal("invalid push request")
	}
	if req.RequestID == "" {
		log.Fatal("missing push request ID")
	}
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(200 * time.Millisecond)
		}
		captured := time.Now().Add(-5 * time.Second).UnixMilli()
		body, _ := json.Marshal(map[string]any{"protocol_version": 1, "request_id": req.RequestID, "result": map[string]any{"profile": req.Payload.Profile, "generation": 7, "sequence": 19 + i, "captured_at_ms": captured, "flags_v1": []int{1}}})
		frame := append([]byte{}, byte(len(body)>>24), byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
		frame = append(frame, body...)
		if _, err := stream.Write(frame); err != nil {
			log.Fatal(err)
		}
		if revoke && i == 1 {
			break
		}
	}
	if revoke {
		fmt.Println("status_peer_push_deliveries=2")
	} else {
		fmt.Println("status_peer_push_deliveries=3")
	}
	select {
	case <-connection.Context().Done():
		fmt.Println("status_peer_client_closed=passed")
	case <-ctx.Done():
		log.Fatal("push client did not close")
	}
}

type bootstrapRecord struct {
	kind    byte
	payload []byte
}

func decodeBootstrapRecord(wire []byte) (bootstrapRecord, error) {
	if len(wire) < bootstrapHeaderSize {
		return bootstrapRecord{}, fmt.Errorf("mapping record header is truncated")
	}
	if string(wire[:4]) != bootstrapMagic || wire[4] != bootstrapVersion {
		return bootstrapRecord{}, fmt.Errorf("mapping record has invalid magic or version")
	}
	payloadLength := int(wire[6])<<8 | int(wire[7])
	if payloadLength > bootstrapMaxPayload || len(wire) != bootstrapHeaderSize+payloadLength {
		return bootstrapRecord{}, fmt.Errorf("mapping record length mismatch or bound exceeded")
	}
	return bootstrapRecord{kind: wire[5], payload: append([]byte(nil), wire[8:]...)}, nil
}

func encodeBootstrapRecord(kind byte, payload []byte) ([]byte, error) {
	if len(payload) > bootstrapMaxPayload || len(payload) > 0xffff {
		return nil, fmt.Errorf("mapping record payload exceeds bound")
	}
	wire := make([]byte, bootstrapHeaderSize+len(payload))
	copy(wire[:4], bootstrapMagic)
	wire[4] = bootstrapVersion
	wire[5] = kind
	wire[6] = byte(len(payload) >> 8)
	wire[7] = byte(len(payload))
	copy(wire[bootstrapHeaderSize:], payload)
	return wire, nil
}

func parseOffer(record bootstrapRecord) ([][]byte, error) {
	if record.kind != bootstrapOffer || len(record.payload) < 1 {
		return nil, fmt.Errorf("expected non-empty OFFER record")
	}
	count := int(record.payload[0])
	if count < 1 || count > 16 || len(record.payload) != 1+count*32 {
		return nil, fmt.Errorf("OFFER profile count or length is invalid")
	}
	profiles := make([][]byte, count)
	seen := make(map[string]struct{}, count)
	for i := 0; i < count; i++ {
		key := append([]byte(nil), record.payload[1+i*32:1+(i+1)*32]...)
		if _, duplicate := seen[string(key)]; duplicate {
			return nil, fmt.Errorf("OFFER contains a duplicate profile key")
		}
		seen[string(key)] = struct{}{}
		profiles[i] = key
	}
	return profiles, nil
}

func selectedProfileIndex(profiles [][]byte, expectedHex string) (byte, bool, error) {
	if expectedHex == "" {
		expectedHex = statusMappingProfileID
	}
	expected, err := hex.DecodeString(expectedHex)
	if err != nil || len(expected) != 32 {
		return 0, false, fmt.Errorf("mapping descriptor SHA-256 must be 32-byte hex")
	}
	for index, profile := range profiles {
		if len(profile) != 32 {
			return 0, false, fmt.Errorf("OFFER profile key must be 32 bytes")
		}
		if bytes.Equal(profile, expected) {
			return byte(index), true, nil
		}
	}
	return 0, false, nil
}

// exchangeControlRecord consumes one client control record from a
// bidirectional stream, writes the peer's response on that same stream, and
// FINs the peer direction. The caller repeats this on the same QUIC
// connection for each protocol turn.
func exchangeControlRecord(ctx context.Context, connection quic.Connection, peerConnection int, expectedKind byte, expectedPayload []byte, responseKind byte, responsePayload []byte) error {
	stream, err := connection.AcceptStream(ctx)
	if err != nil {
		return err
	}
	wire, err := io.ReadAll(stream)
	if err != nil {
		_ = stream.Close()
		return fmt.Errorf("read mapping stream %d: %w", stream.StreamID(), err)
	}
	record, err := decodeBootstrapRecord(wire)
	if err != nil || record.kind != expectedKind {
		_ = stream.Close()
		if err != nil {
			return fmt.Errorf("decode mapping stream %d: %w", stream.StreamID(), err)
		}
		return fmt.Errorf("mapping stream %d kind=%#x expected=%#x", stream.StreamID(), record.kind, expectedKind)
	}
	if !bytes.Equal(record.payload, expectedPayload) {
		_ = stream.Close()
		return fmt.Errorf("mapping stream %d payload %x differs from expected %x", stream.StreamID(), record.payload, expectedPayload)
	}
	if expectedKind == bootstrapOffer {
		fmt.Printf("status_peer_mapping_offer_received=passed peer_connection=%d stream_id=%d bytes=%d\n", peerConnection, stream.StreamID(), len(wire))
	} else if expectedKind == bootstrapConfirm {
		fmt.Printf("status_peer_mapping_confirm_received=passed peer_connection=%d stream_id=%d selected_index=%d\n", peerConnection, stream.StreamID(), expectedPayload[0])
	}
	response, err := encodeBootstrapRecord(responseKind, responsePayload)
	if err != nil {
		_ = stream.Close()
		return err
	}
	if _, err := stream.Write(response); err != nil {
		_ = stream.Close()
		return fmt.Errorf("write mapping response on stream %d: %w", stream.StreamID(), err)
	}
	streamID := stream.StreamID()
	if err := stream.Close(); err != nil {
		return fmt.Errorf("finish mapping response stream %d: %w", streamID, err)
	}
	if responseKind == bootstrapSelect {
		fmt.Printf("status_peer_mapping_select_sent=passed peer_connection=%d stream_id=%d selected_index=%d\n", peerConnection, streamID, responsePayload[0])
	} else if responseKind == bootstrapReady {
		fmt.Printf("status_peer_mapping_ready_sent=passed peer_connection=%d stream_id=%d selected_index=%d\n", peerConnection, streamID, responsePayload[0])
	}
	return nil
}

func sendNoCommonProfile(ctx context.Context, connection quic.Connection, peerConnection int) error {
	stream, err := connection.AcceptStream(ctx)
	if err != nil {
		return err
	}
	wire, err := io.ReadAll(stream)
	if err != nil {
		_ = stream.Close()
		return fmt.Errorf("read OFFER before NO_COMMON_PROFILE: %w", err)
	}
	record, err := decodeBootstrapRecord(wire)
	if err != nil {
		_ = stream.Close()
		return err
	}
	profiles, err := parseOffer(record)
	if err != nil {
		_ = stream.Close()
		return err
	}
	response, err := encodeBootstrapRecord(bootstrapNoCommon, nil)
	if err != nil {
		_ = stream.Close()
		return err
	}
	if _, err := stream.Write(response); err != nil {
		_ = stream.Close()
		return fmt.Errorf("write NO_COMMON_PROFILE: %w", err)
	}
	streamID := stream.StreamID()
	if err := stream.Close(); err != nil {
		return err
	}
	fmt.Printf("status_peer_mapping_offer_received=passed peer_connection=%d stream_id=%d profile_count=%d\n", peerConnection, streamID, len(profiles))
	fmt.Printf("status_peer_mapping_no_common_profile_sent=passed peer_connection=%d stream_id=%d\n", peerConnection, streamID)
	return awaitNoStatusStream(ctx, connection, peerConnection, "no_common_profile")
}

func awaitNoStatusStream(ctx context.Context, connection quic.Connection, peerConnection int, reason string) error {
	streamCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stream, err := connection.AcceptStream(streamCtx)
	if err == nil {
		streamID := stream.StreamID()
		_ = stream.Close()
		return fmt.Errorf("unexpected stream %d after mapping denial on peer connection %d", streamID, peerConnection)
	}
	if streamCtx.Err() == context.DeadlineExceeded {
		fmt.Printf("status_peer_no_status_request=passed peer_connection=%d reason=%s timeout=true\n", peerConnection, reason)
		return nil
	}
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) && appErr.ErrorCode == quic.ApplicationErrorCode(quic.NoError) {
		fmt.Printf("status_peer_no_status_request=passed peer_connection=%d reason=%s connection_closed=true\n", peerConnection, reason)
		return nil
	}
	return fmt.Errorf("observe no status request after %s: %w", reason, err)
}

func serveMappedConnection(ctx context.Context, connection quic.Connection, peerConnection int, mode string, flagsV1 []int) error {
	if mode == "no-common-profile" {
		return sendNoCommonProfile(ctx, connection, peerConnection)
	}
	stream, err := connection.AcceptStream(ctx)
	if err != nil {
		return err
	}
	offerWire, err := io.ReadAll(stream)
	if err != nil {
		_ = stream.Close()
		return fmt.Errorf("read mapping OFFER: %w", err)
	}
	offer, err := decodeBootstrapRecord(offerWire)
	if err != nil {
		_ = stream.Close()
		return err
	}
	profiles, err := parseOffer(offer)
	if err != nil {
		_ = stream.Close()
		return err
	}
	selected, found, err := selectedProfileIndex(profiles, os.Getenv("OZMA_STATUS_MAPPING_PROFILE_SHA256"))
	if err != nil {
		_ = stream.Close()
		return err
	}
	if !found {
		_ = stream.Close()
		return fmt.Errorf("ready mapping mode cannot select the offered status descriptor")
	}
	selectRecord, err := encodeBootstrapRecord(bootstrapSelect, []byte{selected})
	if err != nil {
		_ = stream.Close()
		return err
	}
	if _, err := stream.Write(selectRecord); err != nil {
		_ = stream.Close()
		return fmt.Errorf("write SELECT: %w", err)
	}
	offerStreamID := stream.StreamID()
	if err := stream.Close(); err != nil {
		return err
	}
	fmt.Printf("status_peer_mapping_offer_received=passed peer_connection=%d stream_id=%d profile_count=%d\n", peerConnection, offerStreamID, len(profiles))
	fmt.Printf("status_peer_mapping_select_sent=passed peer_connection=%d stream_id=%d selected_index=%d\n", peerConnection, offerStreamID, selected)

	if err := exchangeControlRecord(ctx, connection, peerConnection, bootstrapConfirm, []byte{selected}, bootstrapReady, []byte{selected}); err != nil {
		return err
	}

	statusStream, err := connection.AcceptStream(ctx)
	if err != nil {
		return fmt.Errorf("accept StatusRead stream on mapped connection: %w", err)
	}
	return serveStatusStream(ctx, connection, peerConnection, statusStream, flagsV1, 1)
}

func serveStatusStream(ctx context.Context, connection quic.Connection, peerConnection int, stream quic.Stream, flagsV1 []int, requestIndex int) error {
	payload, readErr := io.ReadAll(stream)
	if readErr != nil {
		_ = stream.Close()
		return fmt.Errorf("read StatusRead stream %d: %w", stream.StreamID(), readErr)
	}
	var req request
	if err := json.Unmarshal(payload, &req); err != nil || req.ProtocolVersion != 1 || req.Operation != "status_read" || req.Payload.Profile != "org.ozma.indicators/1" || req.RequestID == "" {
		_ = stream.Close()
		return fmt.Errorf("invalid StatusRead request: %s", payload)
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
		_ = stream.Close()
		return fmt.Errorf("write StatusRead response: %w", err)
	}
	streamID := stream.StreamID()
	if err := stream.Close(); err != nil {
		return fmt.Errorf("finish StatusRead response: %w", err)
	}
	fmt.Printf("status_peer_status_request_received=passed peer_connection=%d stream_id=%d order=after_ready\n", peerConnection, streamID)
	fmt.Printf("status_peer_handshake=passed request_index=%d peer_connection=%d\n", requestIndex, peerConnection)
	fmt.Printf("status_peer_request_validated=passed request_index=%d\n", requestIndex)
	fmt.Printf("status_peer_response_sent=passed request_index=%d\n", requestIndex)
	// Keep the connection alive until the client has consumed the response and
	// closed its side. Closing immediately can race the stream FIN and make the
	// client observe CONNECTION_CLOSE instead of the already-written response.
	closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case <-connection.Context().Done():
	case <-closeCtx.Done():
		if ctx.Err() != nil {
			return fmt.Errorf("wait for StatusRead peer close: %w", ctx.Err())
		}
		_ = connection.CloseWithError(0, "done")
	}
	return nil
}
