module example.com/testfiles/app

go 1.22

require (
	github.com/test-files-example/internal-auth v1.2.0
	github.com/sirupsen/Logrus v1.9.3
)

replace github.com/test-files-example/internal-auth => ../../../../tmp/internal-auth
