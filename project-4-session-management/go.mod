module github.com/bordenet/identity-deep-dive/project-4-session-management

go 1.26.0

require (
	github.com/bordenet/identity-deep-dive v1.0.0
	github.com/golang-jwt/jwt/v5 v5.4.0
	github.com/gorilla/mux v1.8.1
	github.com/redis/go-redis/v9 v9.24.1
	github.com/rs/zerolog v1.35.1
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/mattn/go-colorable v0.1.16 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/bordenet/identity-deep-dive => ../
