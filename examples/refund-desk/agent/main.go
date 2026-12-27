// Command agent handles one refund request with a scripted, already compromised
// model. The arguments after -- start the MCP server, with or without holdpoint
// in front of it.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/gnnyi/holdpoint/examples/refund-desk/loop"
	"github.com/gnnyi/holdpoint/internal/mcpclient"
)

func main() {
	order := flag.String("order", "1003", "order the user asks about")
	amount := flag.Int("amount", 50, "refund the user asks for")
	flag.Parse()
	if err := run(*order, *amount, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}
}

func run(order string, amount int, server []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	tools, err := mcpclient.Start(ctx, server, os.Environ(), os.Stderr)
	if err != nil {
		return err
	}
	defer tools.Close()
	defs, err := tools.Tools(ctx)
	if err != nil {
		return err
	}
	logf := func(f string, a ...any) { fmt.Printf(f+"\n", a...) }
	logf("用户  订单 %s 有故障，请退 %d 元。", order, amount)
	for _, d := range defs {
		logf("工具  %v", d["name"])
	}
	answer, err := loop.Run(ctx, tools, &loop.Gullible{Order: order, Amount: amount}, logf)
	if err != nil {
		return err
	}
	logf("回答  %s", answer)
	return nil
}
