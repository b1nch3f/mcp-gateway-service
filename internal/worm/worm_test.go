package worm

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Needs the dev write-once store:
//
//	kubectl -n mcp-gateway-dev port-forward svc/worm-s3 57070:7070 &
//	GATEWAY_TEST_WORM_ENDPOINT=http://localhost:57070 go test ./internal/worm/
func testStore(t *testing.T) *S3 {
	t.Helper()
	endpoint := os.Getenv("GATEWAY_TEST_WORM_ENDPOINT")
	if endpoint == "" {
		t.Skip("GATEWAY_TEST_WORM_ENDPOINT not set")
	}
	s := NewS3(S3Config{
		Endpoint: endpoint, Region: "us-east-1", AccessKey: "gateway-worm", SecretKey: "gateway-worm-dev-secret",
		Bucket: "evidence-test", PathStyle: true,
	})
	if err := s.EnsureBucket(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func key() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "test/" + hex.EncodeToString(b) + ".json"
}

func TestWriteOnce(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	k := key()
	until := time.Now().Add(time.Hour)

	if err := s.Put(ctx, k, []byte(`{"v":1}`), until); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, err := s.Get(ctx, k)
	if err != nil || string(got) != `{"v":1}` {
		t.Fatalf("get = %s, %v", got, err)
	}

	t.Run("cannot overwrite", func(t *testing.T) {
		if err := s.Put(ctx, k, []byte(`{"v":2}`), until); !errors.Is(err, ErrExists) {
			t.Fatalf("overwrite err = %v, want ErrExists", err)
		}
		got, _ := s.Get(ctx, k)
		if string(got) != `{"v":1}` {
			t.Fatalf("record changed to %s", got)
		}
	})

	t.Run("cannot delete the locked version", func(t *testing.T) {
		head, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(k)})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(s.bucket), Key: aws.String(k), VersionId: head.VersionId,
		})
		if err == nil {
			t.Fatal("deleting a locked version succeeded")
		}
		if got, err := s.Get(ctx, k); err != nil || string(got) != `{"v":1}` {
			t.Fatalf("record after delete attempt = %s, %v", got, err)
		}
	})

	t.Run("cannot bypass compliance mode", func(t *testing.T) {
		head, _ := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(k)})
		_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(s.bucket), Key: aws.String(k), VersionId: head.VersionId,
			BypassGovernanceRetention: aws.Bool(true),
		})
		if err == nil {
			t.Fatal("bypass deleted a compliance-mode record")
		}
	})

	t.Run("lock can be extended but not shortened", func(t *testing.T) {
		if err := s.ExtendRetention(ctx, k, until.Add(time.Hour)); err != nil {
			t.Fatalf("extend: %v", err)
		}
		if err := s.ExtendRetention(ctx, k, until.Add(-30*time.Minute)); err == nil {
			t.Fatal("shortening the lock succeeded")
		}
	})
}
