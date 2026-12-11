package main

import (
	"flag"
	"fmt"
	"runtime/debug"

	"dns-forwarder/internal/forwarder"
)

var version = "dev"
var commit string

func main() {
	versionFlag := flag.Bool("version", false, "print version")
	configFlag := flag.String("config", "", "config file (default: config.yaml in current directory)")
	portFlag := flag.Int("port", 0, "override port (e.g. 5353 for testing)")
	listenFlag := flag.String("listen", "", "override listen address")
	flag.Parse()
	if *versionFlag {
		revision := commit
		if revision == "" {
			if info, ok := debug.ReadBuildInfo(); ok {
				for _, setting := range info.Settings {
					if setting.Key == "vcs.revision" {
						revision = setting.Value
						if len(revision) > 8 {
							revision = revision[:8]
						}
						break
					}
				}
			}
		}
		if revision == "" {
			revision = "unknown"
		}
		fmt.Printf("%s-%s\n", version, revision)
		return
	}

	forwarder.Run(*configFlag, *portFlag, *listenFlag)
}
