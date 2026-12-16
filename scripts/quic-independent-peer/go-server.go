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
	payload := make([]byte, len("PING-STREAM"))
	if _, err := io.ReadFull(stream, payload); err != nil {
		log.Fatal(err)
	}
	if string(payload) != "PING-STREAM" {
		log.Fatalf("unexpected stream payload %q", payload)
	}
	if _, err := stream.Write([]byte("PONG-STREAM")); err != nil {
		log.Fatal(err)
	}
	fmt.Println("go_server_stream=passed")
	// The peer retries PING until it receives PONG, then retries ACK whenever
	// it receives a retransmitted PONG. Repeated PINGs and PONGs therefore
	// recover from loss in either direction. The parent context bounds the
	// complete exchange; the per-read deadline only schedules retransmission.
	const retryInterval = 200 * time.Millisecond
	gotPing := false
	for {
		receiveCtx, receiveCancel := context.WithTimeout(ctx, retryInterval)
		datagram, receiveErr := connection.ReceiveDatagram(receiveCtx)
		receiveCancel()
		if receiveErr != nil {
			if ctx.Err() != nil {
				log.Fatal(ctx.Err())
			}
			if !gotPing {
				continue
			}
			if err := connection.SendDatagram([]byte("PONG-DGRAM")); err != nil {
				log.Fatal(err)
			}
			continue
		}

		switch string(datagram) {
		case "PING-DGRAM":
			gotPing = true
			if err := connection.SendDatagram([]byte("PONG-DGRAM")); err != nil {
				log.Fatal(err)
			}
		case "ACK-DGRAM":
			if !gotPing {
				log.Fatal("received datagram acknowledgement before ping")
			}
			if _, err := stream.Write([]byte("DGRAM-ACKED")); err != nil {
				log.Fatal(err)
			}
			if deadline, ok := ctx.Deadline(); ok {
				if err := stream.SetReadDeadline(deadline); err != nil {
					log.Fatal(err)
				}
			}
			completion := make([]byte, len("DGRAM-DONE"))
			if _, err := io.ReadFull(stream, completion); err != nil {
				log.Fatal(err)
			}
			if string(completion) != "DGRAM-DONE" {
				log.Fatalf("unexpected datagram completion %q", completion)
			}
			if _, err := stream.Write([]byte("SERVER-DONE")); err != nil {
				log.Fatal(err)
			}
			// Keep the connection alive until the peer confirms that it received
			// the reliable stream completion. The kernel socket otherwise closes
			// immediately after queueing DGRAM-DONE, racing this read and turning
			// a successful client send into a remote application close.
			for {
				ackCtx, ackCancel := context.WithTimeout(ctx, retryInterval)
				ack, ackErr := connection.ReceiveDatagram(ackCtx)
				ackCancel()
				if ackErr != nil {
					if ctx.Err() != nil {
						log.Fatal(ctx.Err())
					}
					continue
				}
				if string(ack) == "ACK-DGRAM" {
					// A retransmitted PONG can yield a duplicate acknowledgement
					// after the stream completion phase has already begun.
					continue
				}
				if string(ack) == "PING-DGRAM" {
					// A delayed retry can arrive after the client has received a
					// PONG and moved to the completion exchange.
					if err := connection.SendDatagram([]byte("PONG-DGRAM")); err != nil {
						log.Fatal(err)
					}
					continue
				}
				if string(ack) != "DGRAM-DONE-ACK" {
					log.Fatalf("unexpected completion acknowledgement %q", ack)
				}
				if _, err := stream.Write([]byte("SERVER-ACK")); err != nil {
					log.Fatal(err)
				}
				if err := stream.Close(); err != nil {
					log.Fatal(err)
				}
				completionStream, err := connection.AcceptStream(ctx)
				if err != nil {
					log.Fatal(err)
				}
				if deadline, ok := ctx.Deadline(); ok {
					if err := completionStream.SetReadDeadline(deadline); err != nil {
						log.Fatal(err)
					}
				}
				clientAck := make([]byte, len("CLIENT-ACK"))
				if _, err := io.ReadFull(completionStream, clientAck); err != nil {
					log.Fatal(err)
				}
				if string(clientAck) != "CLIENT-ACK" {
					log.Fatalf("unexpected stream completion acknowledgement %q", clientAck)
				}
				if err := completionStream.Close(); err != nil {
					log.Fatal(err)
				}
				fmt.Println("go_server_datagram=passed")
				// Keep the connection open until the peer has received our stream
				// FIN and closes its endpoint. Closing immediately after Write could
				// turn a queued SERVER-ACK into ENOTCONN at the kernel peer.
				select {
				case <-connection.Context().Done():
				case <-ctx.Done():
					log.Fatal(ctx.Err())
				}
				return
			}
		default:
			log.Fatalf("unexpected datagram %q", datagram)
		}
	}
}
