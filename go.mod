module github.com/danielbodart/chase

// quoin's floor: quoin v0.135.40 needs Go 1.27, so chase needs it too.
// chase builds with 1.27 (mise.toml, and go_1_27 in flake.nix).
go 1.27.0

require (
	github.com/danielbodart/frisket v0.205.132
	github.com/danielbodart/quoin v0.139.44
	github.com/vektah/gqlparser/v2 v2.5.64
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/crypto v0.60.0
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0
	google.golang.org/protobuf v1.36.12
	pgregory.net/rapid v1.3.0
)
