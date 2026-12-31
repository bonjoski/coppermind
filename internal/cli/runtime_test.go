package cli

import (
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/epvp"
)

func TestInitManagerClusterRequiresPostgresURL(t *testing.T) {
	t.Setenv("COPPERMIND_PROFILE", "cluster")
	t.Setenv("COPPERMIND_POSTGRES_URL", "")
	t.Setenv("COPPERMIND_DATA_DIR", t.TempDir())

	_, _, err := InitManager("", "", epvp.Policy{}, false)
	if err == nil {
		t.Fatal("expected InitManager to fail closed in cluster profile without COPPERMIND_POSTGRES_URL")
	}
	if !strings.Contains(err.Error(), "COPPERMIND_POSTGRES_URL") {
		t.Fatalf("expected error mentioning COPPERMIND_POSTGRES_URL, got: %v", err)
	}
}

func TestInitBrokerClusterRequiresRabbitMQURL(t *testing.T) {
	t.Setenv("COPPERMIND_PROFILE", "cluster")
	t.Setenv("COPPERMIND_RABBITMQ_URL", "")

	_, err := InitBroker()
	if err == nil {
		t.Fatal("expected InitBroker to fail closed in cluster profile without COPPERMIND_RABBITMQ_URL")
	}
	if !strings.Contains(err.Error(), "COPPERMIND_RABBITMQ_URL") {
		t.Fatalf("expected error mentioning COPPERMIND_RABBITMQ_URL, got: %v", err)
	}
}
