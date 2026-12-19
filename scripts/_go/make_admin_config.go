package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	dir := os.Getenv("CERBOS_TEST_WORK")
	source := os.Getenv("CERBOS_TEST_SOURCE")
	if dir == "" || source == "" {
		panic("CERBOS_TEST_WORK and CERBOS_TEST_SOURCE are required")
	}
	passwordBytes := make([]byte, 24)
	if _, err := rand.Read(passwordBytes); err != nil {
		panic(err)
	}
	password := base64.RawURLEncoding.EncodeToString(passwordBytes)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	config := fmt.Sprintf(`server:
  httpListenAddr: "127.0.0.1:%s"
  grpcListenAddr: "127.0.0.1:%s"
  tls:
    cert: %s
    key: %s
  adminAPI:
    enabled: true
    adminCredentials:
      username: local-audit
      passwordHash: %s
storage:
  driver: sqlite3
  sqlite3:
    dsn: "file:%s?mode=rwc&cache=shared&_fk=true"
`, os.Getenv("CERBOS_ADMIN_HTTP_PORT"), os.Getenv("CERBOS_ADMIN_GRPC_PORT"), filepath.Join(source, "internal/test/testdata/server/tls.crt"), filepath.Join(source, "internal/test/testdata/server/tls.key"), base64.StdEncoding.EncodeToString(hash), filepath.Join(dir, "admin.sqlite"))
	if err := os.WriteFile(filepath.Join(dir, "admin-config.yaml"), []byte(config), 0600); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "admin-test-password"), []byte(password), 0600); err != nil {
		panic(err)
	}
	fmt.Println("Created local Admin API test configuration")
}
