package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

func TestBootstrapOfferMatchesSDKGolden(t *testing.T) {
	first := bytes.Repeat([]byte{0x11}, 32)
	second := bytes.Repeat([]byte{0x22}, 32)
	payload := append([]byte{2}, first...)
	payload = append(payload, second...)
	wire, err := encodeBootstrapRecord(bootstrapOffer, payload)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString("4f5a4d420101004102" + strings.Repeat("11", 32) + strings.Repeat("22", 32))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire, want) {
		t.Fatalf("OFFER differs from SDK golden\n got: %x\nwant: %x", wire, want)
	}
	record, err := decodeBootstrapRecord(wire)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := parseOffer(record)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 2 || !bytes.Equal(profiles[0], first) || !bytes.Equal(profiles[1], second) {
		t.Fatalf("parsed profiles do not preserve offered key order: %x", profiles)
	}
	index, found, err := selectedProfileIndex(profiles, strings.Repeat("22", 32))
	if err != nil || !found || index != 1 {
		t.Fatalf("selected profile index = %d, found=%t, err=%v; want 1,true,nil", index, found, err)
	}
}

func TestBootstrapControlRecordGoldens(t *testing.T) {
	for _, test := range []struct {
		kind byte
		want string
	}{
		{bootstrapSelect, "4f5a4d420102000101"},
		{bootstrapConfirm, "4f5a4d420103000101"},
		{bootstrapReady, "4f5a4d420104000101"},
		{bootstrapNoCommon, "4f5a4d4201050000"},
	} {
		payload := []byte(nil)
		if test.kind != bootstrapNoCommon {
			payload = []byte{1}
		}
		wire, err := encodeBootstrapRecord(test.kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(wire); got != test.want {
			t.Errorf("record kind %#x = %s, want %s", test.kind, got, test.want)
		}
		record, err := decodeBootstrapRecord(wire)
		if err != nil || record.kind != test.kind || !bytes.Equal(record.payload, payload) {
			t.Errorf("roundtrip kind %#x = %#v, %v", test.kind, record, err)
		}
	}
}

func TestBootstrapRejectsMalformedOfferAndFrame(t *testing.T) {
	validKey := bytes.Repeat([]byte{0x11}, 32)
	for _, test := range []struct {
		name string
		wire []byte
	}{
		{name: "truncated header", wire: []byte("OZMB")},
		{name: "wrong version", wire: []byte{'O', 'Z', 'M', 'B', 2, bootstrapOffer, 0, 1, 0}},
		{name: "length mismatch", wire: []byte{'O', 'Z', 'M', 'B', 1, bootstrapOffer, 0, 2, 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decodeBootstrapRecord(test.wire); err == nil {
				t.Fatal("malformed frame was accepted")
			}
		})
	}
	for _, test := range []struct {
		name    string
		payload []byte
	}{
		{name: "empty", payload: nil},
		{name: "zero profiles", payload: []byte{0}},
		{name: "truncated profile", payload: append([]byte{1}, validKey[:31]...)},
		{name: "duplicate profiles", payload: append(append([]byte{2}, validKey...), validKey...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			record, err := decodeBootstrapRecord(mustEncodeRecord(t, bootstrapOffer, test.payload))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parseOffer(record); err == nil {
				t.Fatal("invalid OFFER was accepted")
			}
		})
	}
}

func mustEncodeRecord(t *testing.T, kind byte, payload []byte) []byte {
	t.Helper()
	wire, err := encodeBootstrapRecord(kind, payload)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestSelectedProfileIndexRejectsInvalidDigestAndReportsNoMatch(t *testing.T) {
	profiles := [][]byte{bytes.Repeat([]byte{0x11}, 32)}
	if _, _, err := selectedProfileIndex(profiles, "not-a-digest"); err == nil {
		t.Fatal("invalid descriptor digest was accepted")
	}
	index, found, err := selectedProfileIndex(profiles, strings.Repeat("22", 32))
	if err != nil || found || index != 0 {
		t.Fatalf("unoffered profile result = %d,%t,%v; want 0,false,nil", index, found, err)
	}
}

func TestMappedConnectionNegotiatesThenServesStatusOnSameConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	listener, err := quic.ListenAddr("127.0.0.1:0", testTLSServerConfig(t), &quic.Config{EnableDatagrams: false})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverResult := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept(ctx)
		if acceptErr != nil {
			serverResult <- acceptErr
			return
		}
		serverResult <- serveMappedConnection(ctx, connection, 1, "ready", []int{5})
	}()
	client, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, // Test certificate is generated locally.
		NextProtos:         []string{"ozma-status/1"},
		MinVersion:         tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: false})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "test complete")

	profile, err := hex.DecodeString(statusMappingProfileID)
	if err != nil {
		t.Fatal(err)
	}
	offerPayload := append([]byte{1}, profile...)
	offerStreamID, selectRecord := exchangeTestControlRecord(t, ctx, client, bootstrapOffer, offerPayload)
	if selectRecord.kind != bootstrapSelect || len(selectRecord.payload) != 1 || selectRecord.payload[0] != 0 {
		t.Fatalf("SELECT = %#v, want profile index 0", selectRecord)
	}
	confirmStreamID, readyRecord := exchangeTestControlRecord(t, ctx, client, bootstrapConfirm, []byte{0})
	if readyRecord.kind != bootstrapReady || !bytes.Equal(readyRecord.payload, []byte{0}) {
		t.Fatalf("READY = %#v, want profile index 0", readyRecord)
	}
	if confirmStreamID <= offerStreamID {
		t.Fatalf("control stream IDs are not ordered: OFFER=%d CONFIRM=%d", offerStreamID, confirmStreamID)
	}

	statusStream, err := client.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	statusStreamID := statusStream.StreamID()
	requestBytes, err := json.Marshal(request{
		ProtocolVersion: 1,
		RequestID:       "same-connection-status",
		Operation:       "status_read",
		Payload: struct {
			Profile string     `json:"profile"`
			After   *[2]uint64 `json:"after,omitempty"`
		}{Profile: "org.ozma.indicators/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := statusStream.Write(requestBytes); err != nil {
		t.Fatal(err)
	}
	if err := statusStream.Close(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(statusStream)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		RequestID string `json:"request_id"`
		Result    struct {
			Profile    string `json:"profile"`
			Generation int    `json:"generation"`
			Sequence   int    `json:"sequence"`
		} `json:"result"`
	}
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.RequestID != "same-connection-status" || decoded.Result.Profile != "org.ozma.indicators/1" || decoded.Result.Generation != 7 || decoded.Result.Sequence != 19 {
		t.Fatalf("StatusRead response = %#v", decoded)
	}
	if statusStreamID <= confirmStreamID {
		t.Fatalf("StatusRead stream did not follow mapping streams: CONFIRM=%d STATUS=%d", confirmStreamID, statusStreamID)
	}
	if err := client.CloseWithError(0, "test complete"); err != nil {
		t.Fatal(err)
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
}

func TestNoCommonProfileDoesNotAcceptStatusOnConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	listener, err := quic.ListenAddr("127.0.0.1:0", testTLSServerConfig(t), &quic.Config{EnableDatagrams: false})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverResult := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept(ctx)
		if acceptErr != nil {
			serverResult <- acceptErr
			return
		}
		serverResult <- serveMappedConnection(ctx, connection, 1, "no-common-profile", []int{5})
	}()
	client, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, // Test certificate is generated locally.
		NextProtos:         []string{"ozma-status/1"},
		MinVersion:         tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: false})
	if err != nil {
		t.Fatal(err)
	}
	offerStream, err := client.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeBootstrapRecord(bootstrapOffer, append([]byte{1}, bytes.Repeat([]byte{0x11}, 32)...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := offerStream.Write(wire); err != nil {
		t.Fatal(err)
	}
	if err := offerStream.Close(); err != nil {
		t.Fatal(err)
	}
	rejectWire, err := io.ReadAll(offerStream)
	if err != nil {
		t.Fatal(err)
	}
	reject, err := decodeBootstrapRecord(rejectWire)
	if err != nil || reject.kind != bootstrapNoCommon || len(reject.payload) != 0 {
		t.Fatalf("NO_COMMON_PROFILE = %#v, err=%v", reject, err)
	}
	if err := client.CloseWithError(0, "no common profile"); err != nil {
		t.Fatal(err)
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
}

func exchangeTestControlRecord(t *testing.T, ctx context.Context, connection quic.Connection, kind byte, payload []byte) (quic.StreamID, bootstrapRecord) {
	t.Helper()
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	streamID := stream.StreamID()
	wire, err := encodeBootstrapRecord(kind, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write(wire); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(stream)
	if err != nil {
		t.Fatal(err)
	}
	record, err := decodeBootstrapRecord(response)
	if err != nil {
		t.Fatal(err)
	}
	return streamID, record
}

func testTLSServerConfig(t *testing.T) *tls.Config {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "quic-test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Minute),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: privateKey}
	return &tls.Config{Certificates: []tls.Certificate{leaf}, NextProtos: []string{"ozma-status/1"}, MinVersion: tls.VersionTLS13}
}
