package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	quic "github.com/quic-go/quic-go"
)

func main() {
	certificatePEM, err := os.ReadFile("/test-root.pem")
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certificatePEM) {
		log.Fatal("could not load development test trust anchor")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connection, err := quic.DialAddr(ctx, "192.168.77.1:4444", &tls.Config{
		RootCAs:    roots,
		ServerName: "server.test",
		NextProtos: []string{"ozma/1"},
		MinVersion: tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		log.Fatal(err)
	}
	defer connection.CloseWithError(0, "done")
	fmt.Println("go_client_handshake=passed")
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := stream.Write([]byte("PING-STREAM")); err != nil {
		log.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		log.Fatal(err)
	}
	response, err := io.ReadAll(stream)
	if err != nil {
		log.Fatal(err)
	}
	if string(response) != "PONG-STREAM" {
		log.Fatalf("unexpected stream response %q", response)
	}
	fmt.Println("go_client_stream=passed")
	if err := connection.SendDatagram([]byte("PING-DGRAM")); err != nil {
		log.Fatal(err)
	}
	datagram, err := connection.ReceiveDatagram(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if string(datagram) != "PONG-DGRAM" {
		log.Fatalf("unexpected datagram response %q", datagram)
	}
	fmt.Println("go_client_datagram=passed")
}
