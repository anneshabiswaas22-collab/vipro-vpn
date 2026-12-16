// Command tenant-access serves the opt-in Vipro desktop authorization adapter.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/hiddify/hiddify-core/auth/rebac"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: tenant-access ENROLLMENT_DIRECTORY")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := rebac.Serve(ctx, os.Args[1]); err != nil {
		log.Fatal(err)
	}
}
