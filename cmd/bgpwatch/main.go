package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"runtime/debug"

	"github.com/mellowdrifter/bgpwatch/internal/server"
)

func main() {
	srid := flag.String("rid", "0.0.0.1", "router id")
	logs := flag.String("log", "", "log location, stdout if not given")
	port := flag.Int("port", 179, "listen port")
	grpcPort := flag.Int("grpc", 1179, "gRPC listen port")
	httpPort := flag.Int("http", 1180, "HTTP stats listen port")
	metricsAddr := flag.String("metrics-addr", ":9103", "Prometheus metrics listen address (\"off\" to disable)")
	showVersion := flag.Bool("version", false, "print version information and exit")
	weor := flag.Bool("endofrib", false, "log updates only when EoR received")
	quiet := flag.Bool("quiet", false, "suppress per-update logging, show only periodic stats")
	ignoreComms := flag.Bool("ignore-communities", false, "ignore and discard BGP communities and large communities")
	configFile := flag.String("config", "", "path to JSON configuration file containing peer IPs and MD5 passwords")
	gcPercent := flag.Int("gogc", 50, "set the garbage collection target percentage")
	memLimit := flag.Int64("memlimit", 3500, "set memory limit in MiB")
	asn := flag.Uint("asn", 64533, "my autonomous system number")
	flag.Parse()

	if *showVersion {
		ver, commit, goVer := server.BuildInfo()
		fmt.Printf("bgpwatch %s (commit: %s, go: %s)\n", ver, commit, goVer)
		return
	}

	go http.ListenAndServe("localhost:6060", nil)

	// Apply memory tuning
	debug.SetGCPercent(*gcPercent)
	debug.SetMemoryLimit(*memLimit * 1024 * 1024)
	log.Printf("Runtime tuning: GOGC=%d, MemLimit=%d MiB\n", *gcPercent, *memLimit)

	rid, err := server.GetRid(*srid)
	if err != nil {
		log.Fatalf("Unable to convert %s to RID format: %v", *srid, err)
	}

	var peersMap map[string]server.PeerConfig
	if *configFile != "" {
		peersMap, err = server.LoadConfigFile(*configFile)
		if err != nil {
			log.Fatalf("Failed to load config file: %v", err)
		}
	}

	conf := server.Config{
		Rid:               rid,
		Port:              *port,
		GrpcPort:          *grpcPort,
		HttpPort:          *httpPort,
		MetricsAddr:       *metricsAddr,
		Logfile:           *logs,
		Eor:               *weor,
		Quiet:             *quiet,
		IgnoreCommunities: *ignoreComms,
		PeersConfig:       peersMap,
		Asn:               uint32(*asn),
	}

	if *gcPercent != 100 {
		debug.SetGCPercent(*gcPercent)
		log.Printf("GOGC set to %d\n", *gcPercent)
	}

	// Set up log file
	if conf.Logfile != "" {
		f, err := os.OpenFile(conf.Logfile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			log.Fatalf("failed to open logfile: %v", err)
		}
		defer f.Close()
		log.SetOutput(f)
	} else {
		log.SetOutput(os.Stdout)
	}

	// Start server
	serv := server.New(conf)
	serv.Start()
}
