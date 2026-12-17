// Command server runs the unified security platform on :8080.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"time"

	"secplatform/internal/api"
	"secplatform/internal/auth"
	"secplatform/internal/autopatch/ai"
	"secplatform/internal/rbac"
)

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		log.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func chooseProvider() ai.Provider {
	key := os.Getenv("GROQ_API_KEY")
	if key == "" {
		log.Println("GROQ_API_KEY not set: auto-patcher uses the stub provider")
		return ai.StubProvider{}
	}
	return ai.NewGroqProvider(key, "openai/gpt-oss-20b")
}

func main() {
	// Token secret: from the environment, else random (tokens then die on restart).
	secret := os.Getenv("PLATFORM_TOKEN_SECRET")
	if secret == "" {
		secret = randomHex(32)
		log.Println("PLATFORM_TOKEN_SECRET not set: using a random one (sessions end on restart)")
	}
	users := auth.NewStore([]byte(secret), 8*time.Hour)

	// Demo accounts, one per role. Passwords come from PLATFORM_DEMO_PASSWORD,
	// otherwise a random one per account is generated and printed once.
	// No password is hard-coded in the source.
	demo := []struct {
		name string
		role rbac.Role
	}{{"admin", rbac.Admin}, {"sara", rbac.SecurityEngineer}, {"omar", rbac.Developer}, {"lina", rbac.Employee}}
	shared := os.Getenv("PLATFORM_DEMO_PASSWORD")
	for _, d := range demo {
		pw := shared
		if pw == "" {
			pw = randomHex(6)
			log.Printf("demo account  %-6s role=%-17s password=%s", d.name, d.role, pw)
		}
		if err := users.Add(d.name, pw, d.role); err != nil {
			log.Fatal(err)
		}
	}

	srv := api.New(users, chooseProvider())
	server := &http.Server{
		Addr:              ":8080",
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Println("security platform listening on :8080")
	log.Fatal(server.ListenAndServe())
}
