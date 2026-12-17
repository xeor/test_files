// Deliberately outdated versions with known CVEs. Test data for dependency scanners.
module test-files.example/vulnerable

go 1.25

require (
	github.com/dgrijalva/jwt-go v3.2.0+incompatible
	github.com/gin-gonic/gin v1.6.0
	golang.org/x/crypto v0.0.0-20200220183623-bac4c82f6975
	golang.org/x/net v0.0.0-20200202094626-16171245cfb2
	golang.org/x/text v0.3.0
	gopkg.in/yaml.v2 v2.2.2
)
