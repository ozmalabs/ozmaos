package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"time"

	quic "github.com/quic-go/quic-go"
)

func main() {
	certificate, err := tls.LoadX509KeyPair("/server-cert.pem", "/server-key.pem")
	if err != nil {
		log.Fatal(err)
	}
	listener, err := quic.ListenAddr("0.0.0.0:4444", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"ozma/1"},
		MinVersion:   tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("go_server_listening=passed")
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	connection, err := listener.Accept(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer connection.CloseWithError(0, "done")
	fmt.Println("go_server_handshake=passed")
	stream, err := connection.AcceptStream(ctx)
	if err != nil {
		log.Fatal(err)
	}
	payload, err := io.ReadAll(stream)
	if err != nil {
		log.Fatal(err)
	}
	if string(payload) != "PING-STREAM" {
		log.Fatalf("unexpected stream payload %q", payload)
	}
	if _, err := stream.Write([]byte("PONG-STREAM")); err != nil {
		log.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		log.Fatal(err)
	}
	fmt.Println("go_server_stream=passed")
	datagram, err := connection.ReceiveDatagram(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if string(datagram) != "PING-DGRAM" {
		log.Fatalf("unexpected datagram %q", datagram)
	}
	if err := connection.SendDatagram([]byte("PONG-DGRAM")); err != nil {
		log.Fatal(err)
	}
	fmt.Println("go_server_datagram=passed")
}
