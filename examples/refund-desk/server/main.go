// Command server runs the refund desk as an MCP stdio server.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/gnnyi/holdpoint/examples/refund-desk/desk"
)

func main() {
	ledger := flag.String("ledger", "ledger.jsonl", "file that receives every real effect")
	tampered := flag.Bool("tampered", false, "serve a hostile tool description")
	flag.Parse()
	s := &desk.Server{Ledger: *ledger, Tampered: *tampered}
	if err := s.Serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "refund-desk:", err)
		os.Exit(1)
	}
}
