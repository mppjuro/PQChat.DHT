package main

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// A surviving Go peer has no other Kademlia routes after its bootstrap peer exits.
func TestLastPeerAcknowledgesOnlyStoredRecords(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, kad, err := startGoLibp2pHost(ctx, "127.0.0.1", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	bridge := newWireBridgeServer(kad, []byte(host.ID()))
	for _, salt := range [][]byte{nil, []byte("last-peer")} {
		key, value, _, err := buildSignedSelfCheckRecord(2, salt)
		if err != nil {
			t.Fatal(err)
		}
		if err := bridge.putIntoKadDHT(ctx, key, value); err != nil {
			t.Fatalf("isolated PUT: %v", err)
		}
		got, err := bridge.getFromKadDHT(ctx, key)
		if err != nil || !bytes.Equal(got, value) {
			t.Fatalf("isolated GET mismatch: %v", err)
		}
		bad := bytes.Clone(value)
		bad[len(bad)-1] ^= 1
		if err := bridge.putIntoKadDHT(ctx, key, bad); err == nil {
			t.Fatal("corrupt value was acknowledged")
		}
		stopped, stop := context.WithCancel(ctx)
		stop()
		if err := bridge.putIntoKadDHT(stopped, key, value); err == nil {
			t.Fatal("cancelled PUT was acknowledged")
		}
	}
}
