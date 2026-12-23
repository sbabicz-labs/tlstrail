// tlstrail inspects one website or a saved certificate chain.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

const version = "1.0.0"

//go:embed report.html
var page string

var reportTemplate = template.Must(template.New("trace").Funcs(helpers).Parse(page))

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, stderr io.Writer) int {
	fs := flag.NewFlagSet("tlstrail", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: tlstrail [options] HOST[:PORT] or https://HOST/path")
		fmt.Fprintln(stderr, "       tlstrail -ui")
		fmt.Fprintln(stderr, "       tlstrail -check-update")
		fmt.Fprintln(stderr, "Inspect an HTTPS exchange and write an interactive HTML report in the current directory.")
		fs.PrintDefaults()
	}
	var o options
	fs.DurationVar(&o.timeout, "timeout", 15*time.Second, "deadline per hop and for the optional proof phase")
	fs.IntVar(&o.redirects, "redirects", 5, "maximum HTTPS redirects (0–10)")
	fs.BoolVar(&o.proof, "proof", false, "request and verify inclusion proofs from public CT logs")
	fs.StringVar(&o.capture, "capture", "", "record this connection's TCP headers on an interface using system tcpdump")
	chainFile := fs.String("chain", "", "inspect a leaf-first PEM file without contacting the website")
	jsonMode := fs.Bool("json", false, "write JSON to stdout (no HTML unless -html is set)")
	file := fs.String("html", "", "write HTML to a new file at this path")
	printVersion := fs.Bool("version", false, "print version and policy snapshot date")
	update := fs.Bool("check-update", false, "check GitHub for a newer stable release and exit")
	ui := fs.Bool("ui", false, "start a private browser session on the loopback interface")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *printVersion {
		fmt.Fprintln(out, "tlstrail", version, "· policy", snapshotDate)
		return 0
	}
	if *update {
		if fs.NArg() != 0 || fs.NFlag() != 1 {
			fs.Usage()
			return 2
		}
		info := checkUpdate(ctx)
		if info.Failed {
			fmt.Fprintln(stderr, info.Text)
			return 1
		}
		fmt.Fprintln(out, info.Text)
		if info.URL != "" {
			fmt.Fprintln(out, info.URL)
		}
		return 0
	}
	if (!*ui && fs.NArg() != 1) || (*ui && (fs.NArg() != 0 || *chainFile != "" || *jsonMode || *file != "")) || o.timeout <= 0 || o.redirects < 0 || o.redirects > 10 {
		fs.Usage()
		return 2
	}
	problem := func(err error) int { fmt.Fprintln(stderr, "tlstrail:", printable(err.Error())); return 2 }
	p, err := loadPolicy()
	if err != nil {
		return problem(err)
	}
	if *ui {
		if err := serve(ctx, p, o, out); err != nil {
			return problem(err)
		}
		return 0
	}
	u, err := target(fs.Arg(0))
	if err != nil {
		return problem(err)
	}
	var r report
	if *chainFile != "" {
		if o.proof || o.capture != "" {
			fmt.Fprintln(stderr, "tlstrail: -chain cannot be combined with -proof or -capture")
			return 2
		}
		chain, err := readChain(*chainFile)
		if err != nil {
			return problem(err)
		}
		r = p.trace(ctx, u, chain, o)
	} else {
		r = p.trace(ctx, u, nil, o)
	}
	if *jsonMode {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			return problem(err)
		}
	} else {
		r.summary(out)
	}
	if !*jsonMode || *file != "" {
		name, err := r.writeHTML(*file)
		if err != nil {
			return problem(err)
		}
		dest := out
		if *jsonMode {
			dest = stderr
		}
		fmt.Fprintln(dest, "Report ·", printable(name))
	}
	if r.Status == fail {
		return 1
	}
	return 0
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '�'
		}
		return r
	}, s)
}

func (r report) summary(out io.Writer) {
	for i, h := range r.Hops {
		fmt.Fprintf(out, "%02d  %s  %s  %s  %s\n", i+1, strings.ToUpper(h.Status), h.Host, h.TLS, h.seconds())
		if len(h.Paths) > 0 && len(h.Paths[0].IDs) > 0 {
			fmt.Fprintln(out, "    ", printable(h.pathNames(h.Paths[0].IDs)))
		} else if len(h.Wire) > 0 {
			fmt.Fprintln(out, "     Supplied ·", printable(h.pathNames(h.Wire)))
		}
		if len(h.Certificates) > 0 {
			fmt.Fprintf(out, "     CT · %d/%d signatures verified, %d operators", h.CT.Verified, len(h.CT.SCTs), h.CT.Operators)
			if r.Proofs {
				n := 0
				for _, s := range h.CT.SCTs {
					if s.Inclusion == "verified" {
						n++
					}
				}
				fmt.Fprintf(out, ", %d inclusion proofs", n)
			}
			fmt.Fprintln(out)
		}
		if len(h.Records) > 0 || len(h.Packets) > 0 {
			fmt.Fprintf(out, "     %d TLS records", len(h.Records))
			if h.Interface != "" {
				fmt.Fprintf(out, " · %d TCP packets on %s", len(h.Packets), printable(h.Interface))
			}
			fmt.Fprintln(out)
		}
		if h.HTTPStatus != 0 {
			fmt.Fprintf(out, "     HEAD · %s %d\n", h.HTTP, h.HTTPStatus)
		}
		for _, f := range h.Findings {
			fmt.Fprintf(out, "     %s · %s · %s\n", strings.ToUpper(f.Status), f.Code, printable(f.Detail))
		}
	}
}

func (r report) writeHTML(name string) (string, error) {
	var err error
	var f *os.File
	if name == "" {
		f, err = os.CreateTemp(".", "tlstrail-"+r.Time.Format("20060102-150405")+"-*.html")
	} else {
		f, err = os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	}
	if err != nil {
		return "", err
	}
	err = reportTemplate.Execute(f, r)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return filepath.Abs(f.Name())
}
